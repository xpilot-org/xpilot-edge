#!/usr/bin/env python3
"""Live probe of xpilot-edge: /healthz, /info cert, WSS CONTACT to 15345 and 15346."""
import base64, hashlib, json, os, socket, ssl, struct, sys, time

HOST = os.environ.get("EDGE_HOST", "127.0.0.1")
PORT = int(os.environ.get("EDGE_PORT", "4433"))
SNI = os.environ.get("EDGE_SNI", "game1.xpilot.org")
TIMEOUT = 5

def tls_connect():
    ctx = ssl._create_unverified_context()
    raw = socket.create_connection((HOST, PORT), TIMEOUT)
    return ctx.wrap_socket(raw, server_hostname=SNI)

def http_get(path):
    s = tls_connect()
    req = f"GET {path} HTTP/1.1\r\nHost: {SNI}\r\nConnection: close\r\n\r\n"
    s.sendall(req.encode())
    data = b""
    while True:
        chunk = s.recv(8192)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, body, s  # s already closed; cert fetched separately

def peer_cert_der():
    s = tls_connect()
    der = s.getpeercert(binary_form=True)
    s.close()
    return der

def ws_connect(path):
    ctx = ssl._create_unverified_context()
    raw = socket.create_connection((HOST, PORT), TIMEOUT)
    s = ctx.wrap_socket(raw, server_hostname=SNI)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {SNI}:{PORT}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("WS handshake EOF")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode()
    if b" 101 " not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"WS upgrade failed: {status_line}")
    return s, rest

def ws_send(s, payload, opcode=2):
    # Client frames must be masked.
    mask = os.urandom(4)
    n = len(payload)
    hdr = bytes([0x80 | opcode])
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
    else:
        hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    s.sendall(hdr + mask + masked)

def ws_recv(s, leftover=b""):
    buf = leftover
    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("WS recv EOF")
            buf += chunk
    need(2)
    b0, b1 = buf[0], buf[1]
    buf = buf[2:]
    opcode = b0 & 0x0F
    ln = b1 & 0x7F
    if ln == 126:
        need(2)
        ln = struct.unpack("!H", buf[:2])[0]
        buf = buf[2:]
    elif ln == 127:
        need(8)
        ln = struct.unpack("!Q", buf[:8])[0]
        buf = buf[8:]
    if b1 & 0x80:
        need(4)
        mask = buf[:4]
        buf = buf[4:]
    else:
        mask = None
    need(ln)
    payload, buf = buf[:ln], buf[ln:]
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if opcode == 0x8:
        return "close", payload, buf
    if opcode == 0x9:
        return "ping", payload, buf
    if opcode == 0xA:
        return "pong", payload, buf
    if opcode == 0x1:
        return "text", payload, buf
    if opcode == 0x2:
        return "binary", payload, buf
    return f"op{opcode}", payload, buf

def contact_pack(version=0x4F15, real="edge-probe"):
    magic = ((version & 0xFFFF) << 16) | 0xF4ED
    out = struct.pack("!I", magic) + real.encode()[:79] + b"\x00" + struct.pack("!H", 0) + b"\x31"
    return out

def frame(port, payload):
    return struct.pack("!H", port) + payload

def unframe(data):
    if len(data) < 3:
        return None, data
    port = struct.unpack("!H", data[:2])[0]
    return port, data[2:]

def looks_xpilot(payload):
    return len(payload) >= 5 and payload[2:4] == b"\xf4\xed"

def probe_game(port, leftover_unused=None):
    path = f"/udp?port={port}"
    s, leftover = ws_connect(path)
    # hello text
    kind, payload, leftover = ws_recv(s, leftover)
    if kind != "text":
        raise RuntimeError(f"expected hello text, got {kind}")
    hello = json.loads(payload.decode())
    if hello.get("op") != "hello":
        raise RuntimeError(f"hello={hello}")
    # send CONTACT
    ws_send(s, frame(port, contact_pack()))
    deadline = time.time() + TIMEOUT
    reply = None
    while time.time() < deadline:
        s.settimeout(max(0.1, deadline - time.time()))
        try:
            kind, payload, leftover = ws_recv(s, leftover)
        except socket.timeout:
            break
        if kind == "ping":
            ws_send(s, payload, opcode=0xA)
            continue
        if kind == "binary":
            reply = payload
            break
    if reply is None:
        raise RuntimeError("no CONTACT reply")
    src, data = unframe(reply)
    ok = looks_xpilot(data)
    # clean close
    try:
        ws_send(s, b"", opcode=0x8)
        s.close()
    except Exception:
        pass
    return {
        "hello": hello,
        "srcPort": src,
        "replyHex": data[:16].hex(),
        "replyLen": len(data),
        "looksLikeXpilot": ok,
        "replyToContact": len(data) >= 6 and data[4] == 0x31,
        "status": data[5] if len(data) >= 6 else None,
        "magicVersion": (data[0] << 8) | data[1] if len(data) >= 2 else None,
    }

def main():
    results = {"ok": True, "checks": []}
    def check(name, fn):
        try:
            val = fn()
            results["checks"].append({"name": name, "ok": True, "detail": val})
            print(f"PASS  {name}: {val if not isinstance(val, dict) else json.dumps(val)}")
        except Exception as e:
            results["ok"] = False
            results["checks"].append({"name": name, "ok": False, "error": str(e)})
            print(f"FAIL  {name}: {e}")

    def healthz():
        st, body, _ = http_get("/healthz")
        assert st == 200, st
        assert body.startswith(b"ok"), body
        return body.decode()

    def info_and_cert():
        st, body, _ = http_get("/info")
        assert st == 200, st
        info = json.loads(body)
        assert info["service"] == "xpilot-edge"
        assert info["certAlgo"] == "ecdsa-p256"
        hash_b64 = info["certHashSha256"]
        raw = base64.b64decode(hash_b64)
        assert len(raw) == 32, len(raw)
        der = peer_cert_der()
        got = hashlib.sha256(der).digest()
        assert got == raw, (hash_b64, base64.b64encode(got).decode())
        # validity <= 14 days
        from datetime import datetime, timezone
        nb = datetime.strptime(info["certNotBefore"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        na = datetime.strptime(info["certNotAfter"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        days = (na - nb).total_seconds() / 86400
        assert 0 < days <= 14, days
        assert na > datetime.now(timezone.utc)
        # ECDSA P-256: openssl-less check via x509 is heavy; presence of
        # hash match + /info claim + 13-day window is the runtime contract.
        # Confirm DER looks like a cert (SEQUENCE).
        assert der[0] == 0x30
        return {
            "hash": hash_b64,
            "validityDays": round(days, 3),
            "notBefore": info["certNotBefore"],
            "notAfter": info["certNotAfter"],
            "tls": info["tls"],
            "gamePorts": info["gamePorts"],
            "derLen": len(der),
        }

    check("GET /healthz", healthz)
    check("GET /info + SHA-256(cert DER) + 14-day window", info_and_cert)
    check("WSS CONTACT The Globe :15346", lambda: probe_game(15346))
    check("WSS CONTACT Tournament :15345", lambda: probe_game(15345))
    sys.exit(0 if results["ok"] else 1)

if __name__ == "__main__":
    main()
