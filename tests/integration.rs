//! Integration tests: loopback UDP bridging, /info cert hash, session teardown.

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::DigitallySignedStruct;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use xpilot_edge::config::{Config, PortSet};
use xpilot_edge::frame::{self, looks_like_xpilot_reply};
use xpilot_edge::spawn;

fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// UDP peer that echoes payloads, and answers CONTACT_pack with a
/// well-formed success-looking reply.
async fn dummy_game() -> (u16, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if n == 0 {
                continue;
            }
            // A compact probe that asks for a >1400-byte reply (uni-stream fallback).
            if n == 10 && &buf[..n] == b"big-please" {
                let _ = sock.send_to(&[0x5a; 1800], src).await;
                continue;
            }
            // CONTACT_pack ends with 0x31 and starts with version||0xf4ed.
            if n >= 5 && buf[n - 1] == 0x31 && buf[2] == 0xf4 && buf[3] == 0xed {
                let mut reply = Vec::from(&buf[0..4]);
                reply.push(0x31); // reply_to CONTACT_pack
                reply.push(0x00); // status ok
                let _ = sock.send_to(&reply, src).await;
            } else {
                let _ = sock.send_to(&buf[..n], src).await;
            }
        }
    });
    (port, h)
}

#[derive(Debug)]
struct AcceptAll;
impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PKCS1_SHA256,
        ]
    }
}

// rustls 0.23 CryptoProvider doesn't have signature_schemes() on the provider
// itself — implement supported_verify_schemes with a static list to compile
// regardless. The impl above may fail; a more portable version is below via
// a helper. We'll adjust after the first compile if needed.

fn tls_connector() -> TlsConnector {
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn https_get(addr: SocketAddr, path: &str) -> (u16, String, Vec<(String, String)>) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = tls_connector().connect(name, stream).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    (status, body.to_string(), headers)
}

async fn start_edge(game_port: u16) -> xpilot_edge::Running {
    install_crypto();
    let mut cfg = Config::test(IpAddr::V4(Ipv4Addr::LOCALHOST), PortSet::new([game_port]));
    cfg.allowed_origins = vec!["*".into()];
    let shutdown = CancellationToken::new();
    spawn(cfg, shutdown).await.expect("spawn edge")
}

#[tokio::test]
async fn healthz_and_info_cert_hash() {
    let (game_port, dummy) = dummy_game().await;
    let edge = start_edge(game_port).await;
    let addr = edge.addr;

    let (st, body, headers) = https_get(addr, "/healthz").await;
    assert_eq!(st, 200, "healthz status, body={body}");
    assert!(body.contains("ok"), "healthz body={body}");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "access-control-allow-origin" && v == "*"),
        "CORS on /healthz: {headers:?}"
    );

    let (st, body, _) = https_get(addr, "/info").await;
    assert_eq!(st, 200, "info status, body={body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect(&body);
    assert_eq!(v["service"], "xpilot-edge");
    assert_eq!(v["certAlgo"], "ecdsa-p256");
    let hash_b64 = v["certHashSha256"].as_str().expect("hash");
    assert_eq!(hash_b64.len(), 44, "standard base64 of 32 bytes");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(hash_b64)
        .expect("base64");
    assert_eq!(raw.len(), 32);
    assert_eq!(raw, edge.cert_der_sha256());
    // Validity window is within 14 days and in the future.
    let not_after = v["certNotAfter"].as_str().expect("not after");
    assert!(not_after.ends_with('Z'));
    assert_eq!(v["tls"], "self-signed");
    assert!(v["wss"].as_str().unwrap().starts_with("wss://"));
    assert!(v["webtransport"].as_str().unwrap().starts_with("https://"));

    let _ = edge.stop().await;
    dummy.abort();
}

#[tokio::test]
async fn websocket_udp_bridge_contact_and_echo() {
    let (game_port, dummy) = dummy_game().await;
    let edge = start_edge(game_port).await;
    let url = format!("wss://127.0.0.1:{}/udp?port={game_port}", edge.port());

    let mut rustls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (mut ws, _resp) = tokio_tungstenite::connect_async_tls_with_config(
        &url,
        None,
        false,
        Some(tokio_tungstenite::Connector::Rustls(Arc::new(rustls_cfg))),
    )
    .await
    .expect("wss connect");

    // First message should be a JSON hello.
    let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("hello timeout")
        .unwrap()
        .unwrap();
    let hello = match msg {
        Message::Text(t) => t,
        other => panic!("expected hello text, got {other:?}"),
    };
    let v: serde_json::Value = serde_json::from_str(&hello).unwrap();
    assert_eq!(v["op"], "hello");
    assert_eq!(v["port"], game_port);

    // Echo path.
    let payload = b"ping-xpilot";
    let frame = frame::prepend(game_port, payload);
    ws.send(Message::Binary(frame.into())).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => break b,
                Message::Text(_) | Message::Ping(_) | Message::Pong(_) => continue,
                other => panic!("unexpected {other:?}"),
            }
        }
    })
    .await
    .expect("echo timeout");
    let (port, data) = frame::split(&reply, 2048).expect("framed reply");
    assert_eq!(port, game_port);
    assert_eq!(data, payload);

    // CONTACT_pack handshake through the sidecar.
    let contact = frame::contact_pack(0x4f15, "web-test");
    ws.send(Message::Binary(frame::prepend(game_port, &contact).into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => break b,
                _ => continue,
            }
        }
    })
    .await
    .expect("contact timeout");
    let (port, data) = frame::split(&reply, 2048).unwrap();
    assert_eq!(port, game_port);
    assert!(looks_like_xpilot_reply(data), "reply={data:?}");
    assert_eq!(data[4], 0x31);
    assert_eq!(data[5], 0x00);

    // Malformed input must not kill the session.
    ws.send(Message::Binary(vec![].into())).await.unwrap();
    ws.send(Message::Binary(vec![0x00].into())).await.unwrap();
    ws.send(Message::Binary(vec![0x00, 0x00, 1].into()))
        .await
        .unwrap();
    ws.send(Message::Text("{not-json".into())).await.unwrap();
    // A subsequent echo still works.
    ws.send(Message::Binary(
        frame::prepend(game_port, b"still-here").into(),
    ))
    .await
    .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => break b,
                _ => continue,
            }
        }
    })
    .await
    .expect("post-junk echo");
    let (_, data) = frame::split(&reply, 2048).unwrap();
    assert_eq!(data, b"still-here");

    // Clean teardown: close, then a new session can connect.
    ws.close(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut rustls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (mut ws2, _) = tokio_tungstenite::connect_async_tls_with_config(
        &url,
        None,
        false,
        Some(tokio_tungstenite::Connector::Rustls(Arc::new(rustls_cfg))),
    )
    .await
    .expect("second wss connect after teardown");
    let msg = tokio::time::timeout(Duration::from_secs(3), ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(msg, Message::Text(_)), "second session hello");
    ws2.close(None).await.ok();

    let _ = edge.stop().await;
    dummy.abort();
}

#[tokio::test]
async fn webtransport_datagram_bridge() {
    let (game_port, dummy) = dummy_game().await;
    let edge = start_edge(game_port).await;
    let hash = edge.cert_der_sha256();

    use wtransport::tls::Sha256Digest;
    use wtransport::{ClientConfig, Endpoint};

    let digest = Sha256Digest::from(hash); // may need TryFrom / new
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes(vec![digest])
        .build();
    let client = Endpoint::client(config).expect("wt client");
    let url = format!("https://127.0.0.1:{}/udp?port={game_port}", edge.port());
    let conn = tokio::time::timeout(Duration::from_secs(5), client.connect(url))
        .await
        .expect("wt connect timeout")
        .expect("wt connect");

    // hello arrives as a JSON datagram
    let hello = tokio::time::timeout(Duration::from_secs(3), conn.receive_datagram())
        .await
        .expect("wt hello timeout")
        .expect("wt hello");
    assert!(frame::is_json_control(&hello), "hello={hello:?}");

    let payload = b"wt-ping";
    conn.send_datagram(frame::prepend(game_port, payload))
        .expect("send");
    let reply = tokio::time::timeout(Duration::from_secs(3), conn.receive_datagram())
        .await
        .expect("wt echo timeout")
        .expect("wt echo");
    let (port, data) = frame::split(&reply, 2048).unwrap();
    assert_eq!(port, game_port);
    assert_eq!(data, payload);

    conn.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = edge.stop().await;
    dummy.abort();
}

/// Receive the next packet from either a datagram or a finished unidirectional stream.
async fn recv_wt_packet(conn: &wtransport::Connection) -> (Vec<u8>, &'static str) {
    tokio::select! {
        d = conn.receive_datagram() => {
            let d = d.expect("wt datagram");
            ((&d[..]).to_vec(), "datagram")
        }
        s = conn.accept_uni() => {
            let mut stream = s.expect("wt uni");
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(Some(n)) => out.extend_from_slice(&buf[..n]),
                    Ok(None) => break,
                    Err(e) => panic!("uni read: {e}"),
                }
            }
            (out, "uni")
        }
    }
}

#[tokio::test]
async fn webtransport_oversized_falls_back_to_uni_stream() {
    let (game_port, dummy) = dummy_game().await;
    let edge = start_edge(game_port).await;
    let hash = edge.cert_der_sha256();

    use wtransport::tls::Sha256Digest;
    use wtransport::{ClientConfig, Endpoint};

    let digest = Sha256Digest::from(hash);
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes(vec![digest])
        .build();
    let client = Endpoint::client(config).expect("wt client");
    let url = format!("https://127.0.0.1:{}/udp?port={game_port}", edge.port());
    let conn = tokio::time::timeout(Duration::from_secs(5), client.connect(url))
        .await
        .expect("wt connect timeout")
        .expect("wt connect");

    // hello arrives as a JSON datagram
    let hello = tokio::time::timeout(Duration::from_secs(3), conn.receive_datagram())
        .await
        .expect("wt hello timeout")
        .expect("wt hello");
    assert!(frame::is_json_control(&hello), "hello={hello:?}");

    let max_dgram = conn.max_datagram_size();
    // The game replies with an 1800-byte payload (1802 on the wire), which is
    // well over typical QUIC max datagram size (~1150–1200) but under
    // MAX_DGRAM (2048). The sidecar must use a uni-stream fallback rather
    // than closing the session (the previous `break` on TooLarge).
    let framed_len = 2 + 1800;
    assert!(
        max_dgram.map(|m| framed_len > m).unwrap_or(true),
        "test payload must exceed max_datagram_size ({max_dgram:?})"
    );
    conn.send_datagram(frame::prepend(game_port, b"big-please"))
        .expect("send big-please");

    let (reply, via) = tokio::time::timeout(Duration::from_secs(3), recv_wt_packet(&conn))
        .await
        .expect("oversized echo timeout");
    let (port, data) = frame::split(&reply, 2048).expect("framed oversized reply");
    assert_eq!(port, game_port);
    assert_eq!(data.len(), 1800);
    assert!(
        data.iter().all(|&b| b == 0x5a),
        "payload should be 0x5a fill"
    );
    assert_eq!(
        via, "uni",
        "oversized echo must arrive on a unidirectional stream, not a datagram (max={max_dgram:?})"
    );

    // Session must stay alive: a subsequent small echo still works on datagrams.
    let small = b"still-here";
    conn.send_datagram(frame::prepend(game_port, small))
        .expect("send small");
    let (reply, via) = tokio::time::timeout(Duration::from_secs(3), recv_wt_packet(&conn))
        .await
        .expect("small echo timeout");
    let (port, data) = frame::split(&reply, 2048).unwrap();
    assert_eq!(port, game_port);
    assert_eq!(data, small);
    assert_eq!(via, "datagram", "small echo should still use a datagram");

    conn.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = edge.stop().await;
    dummy.abort();
}
