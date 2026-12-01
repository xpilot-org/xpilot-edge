> **Moved:** the canonical copy is
> [`xpilot-web/protocols/TRANSPORT-PROTOCOL.md`](https://github.com/xpilot-org/xpilot-web/blob/main/protocols/TRANSPORT-PROTOCOL.md).

# XPilot WebTransport and WebSocket transport

This is the public protocol spoken by
[`xpilot-edge`](https://github.com/xpilot-org/xpilot-edge), a co-located
sidecar that bridges a browser to a classic, NG, or TNG XPilot game
server. The browser keeps the **classic binary game protocol**; this
sidecar only changes how datagrams travel between the browser and the
game's UDP contact (and login) ports.

```
browser  --WebTransport / WSS-->  xpilot-edge :4433  --UDP-->  xpilots :15345 / :15346
                                      (this host)                  (this host)
```

It is **not** a public UDP relay. The only destination host is the
co-located game (`GAME_ADDR`); the only destination ports are the
configured game ports plus login ports the game itself announced.

The HTTPS meta directory advertises these endpoints in each server's
optional `transports` object — see the
[HTTPS meta API](https://github.com/xpilot-org/xpilot-meta/blob/main/docs/HTTPS-API.md).

Live reference deployment: `game1.xpilot.org:4433` in front of
Tournament (`:15345`, Classic 4.5.5) and The Globe (`:15346`, TNG
5.1.0).

## Endpoints

Default bind: TCP **and** UDP **4433** (chosen so the sidecar never
collides with Caddy on `:443`). Both stay **DNS-only** — never
orange-cloud a game host just to reach this port (Cloudflare cannot
proxy WebTransport `serverCertificateHashes` or the sidecar's
self-signed certificate).

CORS is open on the HTTP endpoints (`Access-Control-Allow-Origin: *`,
methods `GET` and `OPTIONS`, headers `Content-Type, Authorization`,
`Access-Control-Max-Age: 86400`, `Vary: Origin`).

| URL | Protocol | Body |
| --- | --- | --- |
| `https://HOST:4433/healthz` | HTTPS | Plain text `ok <session-count>\n` |
| `https://HOST:4433/info` | HTTPS | JSON described below |
| `https://HOST:4433/udp?port=15346` | WebTransport (HTTP/3 QUIC datagrams) | Binary frames and JSON control datagrams |
| `wss://HOST:4433/udp?port=15346` | WebSocket | Binary frames and text JSON control |
| `wss://HOST:4433/native-ws?port=15346` | WebSocket | Alias of `/udp`, kept for existing `xpilot-web` clients |

An ignored `host=` query parameter is accepted on `/udp` so a client
that already built `?host=&port=` URLs for the legacy gateway can point
at the sidecar by changing only the authority.

`port` is the game **contact** port on the co-located host. If it is
omitted, the sidecar defaults to `15345`. A port of `0`, a non-integer,
or a port that is not in `GAME_PORTS` is rejected (`400` on WebSocket
upgrade; the WebTransport session request is answered as not found).

WebTransport also accepts path `/udp`, `/native-ws`, or `/`.

### `GET /healthz`

Liveness, no JSON. Example: `ok 3\n` means three browser sessions are
open. This is deliberately a different shape from
`https://meta2.xpilot.org/healthz`.

### `GET /info`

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
  "certHashSha256": "dxnbiRhNzVwk42szpZaBXis1RXwlcv3jheRibcxuONA=",
  "certNotBefore": "2026-11-30T00:00:00Z",
  "certNotAfter":  "2026-12-13T00:00:00Z",
  "certSans": ["game1.xpilot.org", "localhost", "127.0.0.1", "157.230.15.236"],
  "tls": "self-signed",
  "sessions": 0
}
```

| Field | Meaning |
| --- | --- |
| `host` / `port` | Public hostname and advertised edge port (`GAME_HOST`, `PUBLIC_PORT` or the bound port) |
| `webtransport` / `wss` | Base URLs; clients append `?port=<contactPort>` |
| `gameAddr` | IPv4/IPv6 of the co-located `xpilots` (`GAME_ADDR`) |
| `gamePorts` | Advertised contact-style ports (well-known `15345` / `15346`, plus any configured port in `1024–15399`) |
| `games` | Human labels: `15345` → Tournament / classic, `15346` → The Globe / tng, anything else → `XPilot` / `unknown` |
| `certAlgo` | Always `ecdsa-p256` for the WebTransport certificate |
| `certHashSha256` | Standard Base64 of `SHA-256(leaf certificate DER)` — the value `serverCertificateHashes` wants |
| `certNotBefore` / `certNotAfter` | RFC 3339 UTC validity of the **WebTransport** certificate |
| `certSans` | Subject Alternative Names on that certificate |
| `tls` | `self-signed` when the TCP (HTTPS/WSS) listener uses the same 13-day cert; `operator-pem` when a Let's Encrypt / operator PEM is installed for TCP only |
| `sessions` | Currently open browser sessions |

Until an operator PEM is installed, `/info` itself is served with the
13-day self-signed certificate, so **browsers cannot fetch `/info`
directly**. Clients must load it from a trusted origin (for example a
small `play.xpilot.org` server-side proxy, or the `transports` object
already published on `https://meta2.xpilot.org/v1/servers.json`) and
then open WebTransport with `serverCertificateHashes`.

## Certificates and `serverCertificateHashes`

WebTransport's [`serverCertificateHashes`](https://w3c.github.io/webtransport/#server-certificate-hashes)
option is how a browser can connect to a host that has no public CA
certificate — including **IP-only servers** (`https://157.230.15.236:4433/udp`).
The specification requires:

- an ECDSA P-256 certificate
- a validity period of **no more than 14 days**

`xpilot-edge` auto-generates such a certificate (issued for **13 days**
so clock skew and inclusive-day counting cannot exceed the cap), writes
it to `CERT_DIR` when set, and rotates it when less than
`ROTATE_BEFORE_SECS` (default 24 hours) remains. The hash published on
`/info` and in the meta `transports.certHashSha256` field always matches
the certificate the WebTransport endpoint is currently presenting.

`certHashSha256` is standard Base64 (RFC 4648, with padding) of the
32-byte SHA-256 digest of the leaf certificate in DER form. In the
browser:

```js
const hash = Uint8Array.from(atob(info.certHashSha256), (c) => c.charCodeAt(0));
const wt = new WebTransport(`${info.webtransport}?port=${contactPort}`, {
  serverCertificateHashes: [{ algorithm: "sha-256", value: hash }],
});
await wt.ready;
```

For **WSS / HTTPS** you can optionally point `TLS_CERT_PEM` and
`TLS_KEY_PEM` at a Let's Encrypt (or other) PEM pair. That material is
used **only** for the TCP listener. WebTransport always keeps the 13-day
self-signed ECDSA P-256 cert, because a typical public CA certificate
is valid for more than 14 days and would be rejected by
`serverCertificateHashes`.

When the WebTransport certificate rotates, the QUIC endpoint is
rebound. Clients that cached a hash across a rotation should treat a
failed WebTransport handshake as a signal to refresh `/info` (or the
meta `transports` object) and retry, or to fall through the fallback
order below.

## Wire framing

The same layout is used for WebTransport datagrams, WebTransport
unidirectional streams, and binary WebSocket frames, matching
`xpilot-web`'s existing gateway:

```
[u16 destination-or-source port, big-endian][UDP payload]
```

- **Client → edge:** `port` is the destination UDP port on the game
  host (the contact port, or a login port the game has already
  announced on this session).
- **Edge → client:** `port` is the source UDP port of the datagram
  from the game.

Rules enforced by the sidecar (malformed frames are dropped, never
tear down the session):

- The frame must be at least 3 bytes (a non-zero port plus at least
  one payload byte) and at most `2 + MAX_DGRAM` bytes (`MAX_DGRAM`
  defaults to 2048).
- Port `0` is rejected.
- The destination port must be on this session's **allowlist** (see
  [Session model](#session-model)).
- Per-session token buckets apply (default 120 packets/s and 65536
  bytes/s, each with a burst of twice the rate). Oversized or
  rate-limited frames increment a drop counter and are discarded.

There is no additional encapsulation of the XPilot game packet. A
classic `CONTACT_pack`, `ENTER_GAME_pack`, or gameplay datagram is
the payload, unchanged.

### Oversized WebTransport packets

QUIC datagrams are capped at the connection's `max_datagram_size`
(typically ~1150–1200 bytes, including the 2-byte port prefix). A busy
XPilot frame can exceed that. When a downstream packet — or a rare
oversized JSON control message — does not fit in a datagram
(`send_datagram` returns `TooLarge`, or the buffer is already larger
than `max_datagram_size`), the sidecar sends the **exact same bytes**
(`[u16be port][payload]`, or the JSON control object) on a new
WebTransport unidirectional stream and finishes the stream. The
session stays open; smaller packets continue to use datagrams. There
is no extra header on the stream: one stream carries exactly one
packet.

Clients must read `incomingUnidirectionalStreams` concurrently with
`datagrams.readable` and feed each finished stream into the same frame
handler. A previous sidecar build closed the session on any
`send_datagram` error, which dropped players mid-game the first time a
frame did not fit.

## JSON control messages

Text WebSocket messages, or — on WebTransport, where there is no
text/binary opcode — a datagram whose first non-space byte is `{`,
carry UTF-8 JSON control objects. The same messages travel in both
directions as text (WebSocket) or as a datagram (WebTransport).

Unknown `op` values and unparseable JSON are ignored.

### `hello` (edge → client)

Sent immediately when a session opens, and again after a successful
`rebind`.

```json
{
  "op": "hello",
  "host": "game1.xpilot.org",
  "ip": "157.230.15.236",
  "port": 15346,
  "local": 40123
}
```

| Field | Meaning |
| --- | --- |
| `host` | Public hostname of the game (`GAME_HOST`) |
| `ip` | `GAME_ADDR`, the address the sidecar will send UDP to |
| `port` | Contact port this session was opened with (`?port=` or the default) |
| `local` | Ephemeral UDP source port of this session's socket on the sidecar (informational) |

### `rebind` (client → edge)

```json
{ "op": "rebind" }
```

Resets the session allowlist back to the contact port and emits a
fresh `hello`. In the current sidecar the ephemeral UDP socket is
**not** replaced (the NAT concern that `rebind` solved on the
multi-IP cloud gateway does not apply on a co-located host). Clients
may still send `rebind` when leaving and re-joining a server so
learned login ports from the previous join are forgotten.

### `ping` / `pong`

```json
{ "op": "ping", "t": 1733040000000 }
```

```json
{ "op": "pong", "t": 1733040000000 }
```

`t` is echoed verbatim (any JSON value, or `null` if omitted). Use it
as a client-side RTT probe. It does not reset anything other than the
session idle timer.

WebSocket `Ping` / `Pong` control frames are also answered at the
WebSocket layer and are independent of this JSON `ping`.

## Session model

Opening a `/udp?port=P` (or `/native-ws`) session:

1. The request `Origin` is checked against `ALLOWED_ORIGINS` (default
   `https://play.xpilot.org`). A missing Origin is allowed (non-browser
   clients). `*` allows every Origin. A rejected WebSocket upgrade
   returns `403`; a rejected WebTransport request is answered as not
   found.
2. `P` must be in `GAME_PORTS` (default `15345,15346,15400-15415`).
3. A session slot is reserved (default caps: 200 total, 8 per client
   IP). If the caps are hit the session is refused (WebSocket close
   code `1008` / policy; WebTransport connection close with an error
   string).
4. The sidecar binds one **ephemeral UDP socket** on `UDP_BIND`
   (default `GAME_ADDR`) and sends `hello`.
5. The allowlist starts as `{P}`.

Traffic:

- Client frames are forwarded to `GAME_ADDR:port` only when `port` is
  on the allowlist.
- Datagrams received from any port on `GAME_ADDR` (and no other host)
  are forwarded to the client, prefixed with that source port. That
  source port is added to the allowlist (capped at 32 ports).
- If a datagram arrives from the contact port and looks like a
  successful `ENTER_GAME` reply (`u16` version, magic `0xf4ed`, pack
  `0x00`, status `0x00`, then a `u16` login port ≥ 1024), that login
  port is also added to the allowlist so the client can switch to it.

Idle: if no client or game traffic is seen for `IDLE_SECS` (default
120), the session is closed (WebSocket close code **`4408`**, reason
`Disconnected after being idle.`; WebTransport error code `4408`,
reason `idle`). The WebTransport server also uses a 3-second QUIC
keep-alive and a 30-second max idle timeout at the transport layer.

On close, the ephemeral UDP socket is torn down and the session slot
is released. There is no session resume: the client opens a new
`/udp?port=` session and starts again from `CONTACT_pack`.

## Client fallback order

A browser client that wants to join `host:contactPort` should:

1. **WebTransport**, when a `transports.webtransport` URL and
   `transports.certHashSha256` (or the same fields from `/info`) are
   available:

   ```js
   const wt = new WebTransport(
     `${transports.webtransport}?port=${contactPort}`,
     { serverCertificateHashes: [{ algorithm: "sha-256", value: hash }] },
   );
   await wt.ready;
   // Send and receive QUIC datagrams with [u16be port][payload].
   // A datagram whose first non-space byte is `{` is control JSON.
   ```

   This is the preferred path: it works with the 13-day self-signed
   certificate, including for IP-only servers.

2. **Direct WSS** to `transports.websocket` (or `/info`'s `wss`), with
   the same `?port=` and the same framing, **when the sidecar presents
   a publicly trusted certificate** (`tls` is `operator-pem` in
   `/info`). A self-signed TCP certificate will be rejected by the
   browser's WebSocket stack.

3. **Legacy gateway** at `wss://play.xpilot.org/...` (the existing
   Node gateway), which still forwards to the server's classic UDP
   contact port. Use this when the server has no `transports` object,
   or when both of the above fail.

If step 1 fails because the certificate hash rotated, refresh the
meta listing (or `/info` via a trusted origin) once and retry step 1
before falling through.

Desktop clients that already speak raw UDP to `host:contactPort`
continue to do so; they do not need this transport.

## Limits and safety

| Limit | Default | Notes |
| --- | --- | --- |
| `MAX_SESSIONS` | 200 | Process-wide |
| `MAX_PER_IP` | 8 | Per client IP |
| `IDLE_SECS` | 120 | Idle close (`4408`) |
| `PPS` | 120 | Packets/s token bucket, burst ×2 |
| `BPS` | 65536 | Payload bytes/s token bucket, burst ×2 |
| `MAX_DGRAM` | 2048 | Max UDP payload; the 2-byte port prefix is extra |
| Allowlist size | 32 | Contact port + ports the game has sent from |

Additional guarantees:

- Destination host is only `GAME_ADDR`. The sidecar will not forward
  to the meta ports (`5500`, `4401`) or to any other process on the
  host unless that port is in `GAME_PORTS` **and** has been allowlisted
  for this session.
- Oversized, short, or malformed frames never panic the process.
- `game1.xpilot.org` (and any host where `xpilots` binds `SERVER_HOST`
  rather than loopback) must set `GAME_ADDR` and `UDP_BIND` to the NIC
  address; packets sent to `127.0.0.1:15346` never arrive.

Runtime configuration is documented in the
[README](../README.md#configuration).

## Related specifications

- [HTTPS meta API v1](https://github.com/xpilot-org/xpilot-meta/blob/main/docs/HTTPS-API.md)
  — `GET /v1/servers.json`, `POST /v1/heartbeat`, the `transports`
  object, `meta` / `meta2` failover, and the UDP meta end-of-life plan
- [Classic meta protocol](https://github.com/xpilot-org/xpilot-meta/blob/main/docs/PROTOCOL.md)
  — UDP `5500` / TCP `4400–4401`, still spoken by unpatched servers
- [WebTransport](https://w3c.github.io/webtransport/) and
  [`serverCertificateHashes`](https://w3c.github.io/webtransport/#server-certificate-hashes)
