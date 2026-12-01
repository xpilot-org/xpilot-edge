> **This repo has moved.** `xpilot-edge` now lives in
> [`xpilot-org/xpilot-web`](https://github.com/xpilot-org/xpilot-web) under
> [`sidecar/`](https://github.com/xpilot-org/xpilot-web/tree/main/sidecar)
> (history preserved), with its protocol spec in
> [`protocols/TRANSPORT-PROTOCOL.md`](https://github.com/xpilot-org/xpilot-web/blob/main/protocols/TRANSPORT-PROTOCOL.md).
> This copy is archived and read-only.

# xpilot-edge

Co-located **WebTransport** (HTTP/3 QUIC datagrams) + **WebSocket** sidecar
for a classic or TNG XPilot game server.

The browser keeps the classic binary packet protocol. This process sits next
to `xpilots` / `xpilot-tng-server` and bridges each browser session through
one ephemeral UDP socket to the local game ports. It is not a public UDP
relay: the only destination is the co-located game.

The [architecture and rationale](https://www.xpilot.org/modern/) explains how
this sidecar fits the 2026 stack. Play in the browser at
[play.xpilot.org](https://play.xpilot.org/), and see the
[xpilot-web](https://github.com/xpilot-org/xpilot-web) client and
[xpilot-meta](https://github.com/xpilot-org/xpilot-meta) directory that
complete it.

```
browser  --WebTransport / WSS-->  xpilot-edge :4433  --UDP-->  xpilots :15345 / :15346
                                      (this host)                  (this host)
```

## Quickstart

Run `xpilot-edge` next to any Classic, NG, TNG, or Infinity `xpilots` server
in under two minutes. Prefer not to use Docker? `cargo build --release` and
run `./target/release/xpilot-edge` with the same environment variables.

### 1. Run `xpilot-edge` next to `xpilots`

```bash
git clone https://github.com/xpilot-org/xpilot-edge.git
cd xpilot-edge
docker build -t xpilot-edge .

mkdir -p ./certs
sudo chown 10001:10001 ./certs   # container runs as uid 10001
docker run -d --name xpilot-edge --restart unless-stopped \
  --network host \
  -v "$(pwd)/certs:/certs" \
  -e GAME_HOST=<YOUR_HOST> \
  -e GAME_ADDR=127.0.0.1 \
  -e GAME_PORTS=15345,15346-15360 \
  -e PORT=4433 \
  -e CERT_DIR=/certs \
  xpilot-edge
```

Replace `<YOUR_HOST>` with your public IP or DNS name. `--network host` (Linux)
lets the sidecar reach `xpilots` on loopback. If `xpilots` binds a LAN IP
instead of `127.0.0.1`, set `GAME_ADDR` to that IP. If you use
`-clientPortStart` / `-clientPortEnd`, set `GAME_PORTS` to the same range
(contact port plus the per-player ports).

### 2. Open port `4433` (UDP and TCP)

Forward **`4433/udp`** (WebTransport / QUIC) and **`4433/tcp`** (`/info` +
WebSocket fallback) on your firewall and router to the game host.

### 3. Connect from [play.xpilot.org](https://play.xpilot.org/)

**Self-hosted / IP-only** (no domain or Let's Encrypt needed):

```bash
curl -sk https://127.0.0.1:4433/info | grep certHashSha256
```

Then open this URL in Chrome or Edge:

```
https://play.xpilot.org/join?host=<YOUR_HOST>&port=15345&direct=1&edge=<YOUR_HOST>:4433&hash=<certHashSha256>
```

**With a domain + Let's Encrypt:** point `TLS_CERT_PEM` / `TLS_KEY_PEM` at
your certificate pair, then paste `<YOUR_DOMAIN>:15345` into **Direct
connect** on [play.xpilot.org](https://play.xpilot.org/). The lobby
auto-discovers `https://<YOUR_DOMAIN>:4433/info` and does not need `&hash=`.

## Protocol

Framing is the same as `xpilot-web`'s gateway, so the browser client can
point at `xpilot-edge` with almost no net-layer change:

```
[u16 destination-or-source port, big-endian][UDP payload]
```

Text (or, on WebTransport, a datagram whose first non-space byte is `{`)
carries control JSON: `{"op":"hello",...}`, `{"op":"rebind"}`, `{"op":"ping"}`.

The formal protocol specification — endpoints, `serverCertificateHashes`,
`[u16be port][payload]` framing, control messages, and the client
fallback order (`WebTransport → direct WSS → legacy gateway`) — is in
[`docs/TRANSPORT-PROTOCOL.md`](docs/TRANSPORT-PROTOCOL.md). The HTTPS
meta directory that advertises these transports is documented in the
[`xpilot-meta` HTTPS API](https://github.com/xpilot-org/xpilot-meta/blob/main/docs/HTTPS-API.md).

## Endpoints

Default bind: TCP **and** UDP `4433` (chosen so we never collide with Caddy
on `:443`, which serves `play.xpilot.org`). Both stay **DNS-only** — never
orange-cloud `game1` / `meta`.

| URL | What |
| --- | --- |
| `https://game1.xpilot.org:4433/healthz` | `ok <session-count>` |
| `https://game1.xpilot.org:4433/info` | JSON: `certHashSha256`, ports, URLs (CORS enabled) |
| `wss://game1.xpilot.org:4433/udp?port=15346` | WebSocket fallback, binary frames |
| `https://game1.xpilot.org:4433/udp?port=15346` | WebTransport datagrams |

`/info` is served with the sidecar's TLS certificate. Until an operator
PEM (Let's Encrypt) is installed, that certificate is the 14-day
self-signed one, so browsers cannot fetch `/info` directly. `xpilot-web`
reads `certHashSha256` from the HTTPS meta directory or from `&hash=` in
the `/join` URL, and only probes `/info` itself when the certificate is
publicly trusted.

### `/info` shape

```json
{
  "service": "xpilot-edge",
  "version": "0.1.0",
  "host": "game1.xpilot.org",
  "port": 4433,
  "webtransport": "https://game1.xpilot.org:4433/udp",
  "wss": "wss://game1.xpilot.org:4433/udp",
  "gameAddr": "157.230.15.236",
  "gamePorts": [15345, 15346],
  "games": [
    {"name": "Tournament", "port": 15345, "variant": "classic"},
    {"name": "The Globe",  "port": 15346, "variant": "tng"}
  ],
  "certAlgo": "ecdsa-p256",
  "certHashSha256": "<standard base64 of SHA-256(cert DER)>",
  "certNotBefore": "2026-11-30T00:00:00Z",
  "certNotAfter":  "2026-12-13T00:00:00Z",
  "certSans": ["game1.xpilot.org", "localhost", "127.0.0.1", "..."],
  "tls": "self-signed",
  "sessions": 0
}
```

`certHashSha256` is exactly the value the browser wants:

```js
const hash = Uint8Array.from(atob(info.certHashSha256), c => c.charCodeAt(0));
const wt = new WebTransport(info.webtransport + "?port=15346", {
  serverCertificateHashes: [{ algorithm: "sha-256", value: hash }],
});
```

## Certificates

WebTransport's `serverCertificateHashes` option requires:

- ECDSA P-256
- validity **no more than 14 days**

`xpilot-edge` auto-generates such a certificate (we issue **13 days** so
clock skew cannot exceed the cap), writes it to `CERT_DIR` when set, and
rotates it when less than `ROTATE_BEFORE_SECS` (default 24 h) remains.
The hash published on `/info` always matches the certificate the
WebTransport endpoint is currently presenting.

For **WSS / HTTPS**, you can optionally point `TLS_CERT_PEM` and
`TLS_KEY_PEM` at a Let's Encrypt (or other) PEM pair. That is used only
for the TCP listener; WebTransport keeps the 14-day self-signed cert.

## Why `GAME_ADDR` is not always `127.0.0.1`

Classic and TNG on `game1.xpilot.org` bind `SERVER_HOST` (the NIC address
`157.230.15.236`), not `0.0.0.0` or loopback. Packets sent to
`127.0.0.1:15346` never arrive. Deploy with:

```
GAME_ADDR=157.230.15.236
UDP_BIND=157.230.15.236
```

so each session's ephemeral socket lives on the same interface as
`xpilots`. Tests and any server that really listens on loopback can leave
the default `GAME_ADDR=127.0.0.1`.

Destination ports are restricted to `GAME_PORTS` (default
`15345,15346,15400-15415`) plus a login port the game itself announced in
an `ENTER_GAME` reply. The sidecar will not forward to meta (`5500`,
`4401`) or anything else on the host.

## Configuration

| Env | Default | Meaning |
| --- | --- | --- |
| `BIND` / `PORT` | `0.0.0.0` / `4433` | TCP + QUIC listen address |
| `GAME_HOST` | `game1.xpilot.org` | Public hostname (SANs + `/info` URLs) |
| `PUBLIC_PORT` | (bound port) | Advertised port if behind a redirect |
| `GAME_ADDR` | `127.0.0.1` | IPv4/IPv6 of the co-located `xpilots` |
| `UDP_BIND` | (`GAME_ADDR`) | Bind address for ephemeral session sockets |
| `GAME_PORTS` | `15345,15346,15400-15415` | Allowed destination ports |
| `ALLOWED_ORIGINS` | `https://play.xpilot.org` | Browser `Origin` allowlist; `*` allows all; missing Origin is allowed (non-browser) |
| `MAX_SESSIONS` / `MAX_PER_IP` | `200` / `8` | Session caps |
| `IDLE_SECS` | `120` | Idle close |
| `PPS` / `BPS` | `120` / `65536` | Per-session token buckets |
| `MAX_DGRAM` | `2048` | Max UDP payload (excluding the 2-byte prefix) |
| `CERT_DIR` | (none) | Persist/rotate the 14-day cert (`cert.pem` + `key.pem`) |
| `TLS_CERT_PEM` / `TLS_KEY_PEM` | (none) | Optional operator cert for TCP only |
| `ROTATE_BEFORE_SECS` | `86400` | Rotate when remaining validity drops below this |
| `CERT_SANS` | (host + localhost + IPs) | Extra SANs for the self-signed cert |
| `RUST_LOG` | `info` | `tracing` filter |

## Build, test, run

```bash
cargo test
# Live probe against a running sidecar (from the game host):
#   python3 scripts/probe.py   # EDGE_HOST=127.0.0.1 EDGE_PORT=4433
cargo build --release
CERT_DIR=./certs GAME_ADDR=127.0.0.1 PORT=4433 ./target/release/xpilot-edge
```

A Docker image is in `Dockerfile`. On `game1` it runs with `network_mode:
host` from `deploy/compose.yaml` as its **own** compose project
(`xpilot-edge`). It does not join `xpilotm` or `xpilot-play`, and it does
not touch Caddy, the Node gateway, or the C/C++ game servers.

```bash
# on the build box
docker build -t xpilot-edge:latest .
docker save xpilot-edge:latest | gzip | ssh beocloud 'gunzip | docker load'
# on the droplet (does not restart any other compose project)
scp deploy/compose.yaml beocloud:/opt/xpilot/edge/compose.yaml
ssh beocloud 'mkdir -p /var/lib/xpilot-edge /opt/xpilot/edge && cd /opt/xpilot/edge && docker compose up -d'
```

Open UDP/TCP `4433` in both UFW and the DigitalOcean cloud firewall
before clients will reach the sidecar. Leave `game1.xpilot.org` DNS-only.

## How `xpilot-web` connects

1. For a meta-listed server, use the `webtransport` URL and `certHashSha256`
   advertised in the HTTPS meta directory. For a direct or unlisted server,
   take the hash from `&hash=` in the `/join` URL, or GET `/info` when the
   certificate is publicly trusted.
2. Prefer `new WebTransport(url + "?port=" + contactPort, { serverCertificateHashes: [...] })`.
3. Fall back to `wss://…/udp?port=…` when the edge has an operator
   certificate (`tls: "operator-pem"` in `/info`). The `play.xpilot.org`
   UDP gateway is used only for meta-listed servers with no sidecar.
4. Framing is `[u16be port][payload]`, with `hello` / `rebind` / `ping`
   JSON. On the WebTransport path, a datagram that starts with `{` is
   control JSON.

## Safety

- One session = one ephemeral UDP socket, torn down on close / idle.
- Destination host is only `GAME_ADDR`; destination ports are only the
  configured game ports (and login ports the game itself announced).
- Session, per-IP, idle, and rate limits. Oversized or malformed frames
  are dropped; they never panic the process.
- Origin checks on WS upgrades and WebTransport session requests.

## License

[GPL-2.0-only](LICENSE). Please report security issues through
[private vulnerability reporting](https://github.com/xpilot-org/xpilot-edge/security/advisories/new).
