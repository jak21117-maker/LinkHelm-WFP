#!/usr/bin/env python3
"""Lab proxy server mimicking the phone's LinkHelm HostService for E2E tests.

  TCP 192.168.74.1:8080  SOCKS5 (no auth), CONNECT + UDP ASSOCIATE
  TCP 192.168.74.1:8081  HTTP proxy (CONNECT + absolute-form request)
  UDP 192.168.74.1:1081  fixed-port SOCKS5 UDP relay

Keep this window open during the VM end-to-end test.
"""
import socket, struct, threading, sys, time
from urllib.parse import urlsplit

HOST = "192.168.74.1"
TCP_PORT = 8080
HTTP_PORT = 8081
UDP_PORT = 1081

log_lock = threading.Lock()

def log(msg):
    with log_lock:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def parse_atyp(data, off):
    """Return (host_str, port, next_off) or None for unsupported ATYP."""
    if off >= len(data):
        return None
    atyp = data[off]
    if atyp == 1 and len(data) >= off + 7:
        host = socket.inet_ntoa(data[off+1:off+5])
        port = struct.unpack(">H", data[off+5:off+7])[0]
        return host, port, off + 7
    if atyp == 3 and len(data) >= off + 2:
        n = data[off+1]
        if len(data) < off + 2 + n + 2:
            return None
        host = data[off+2:off+2+n].decode(errors="replace")
        port = struct.unpack(">H", data[off+2+n:off+4+n])[0]
        return host, port, off + 4 + n
    if atyp == 4 and len(data) >= off + 19:
        host = socket.inet_ntop(socket.AF_INET6, data[off+1:off+17])
        port = struct.unpack(">H", data[off+17:off+19])[0]
        return host, port, off + 19
    return None

def udp_worker(udp):
    """Fixed-port UDP relay: one packet header per datagram (SOCKS5 RFC)."""
    peers = {}   # src_addr -> (client_locked_addr)
    flows = {}   # (dst,port) -> outbound socket + reader started
    udp.settimeout(None)
    try:
        while True:
            data, src = udp.recvfrom(65536)
            if len(data) < 10 or data[3] not in (1, 3, 4):
                continue
            key = parse_atyp(data, 3)
            if not key:
                continue
            dst, port, off = key
            payload = data[off:]
            if not payload:
                continue
            flow = flows.get((dst, port))
            if flow is None:
                out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                out.bind(("0.0.0.0", 0))
                flows[(dst, port)] = out

                def reader(out=out, dst=dst, port=port, src=src):
                    try:
                        while True:
                            resp, _ = out.recvfrom(65536)
                            hdr = struct.pack("!BBBB", 0, 0, 0, 1) + \
                                  socket.inet_aton(dst) + struct.pack(">H", port)
                            udp.sendto(hdr + resp, src)
                    except OSError:
                        pass
                threading.Thread(target=reader, daemon=True).start()
                log(f"UDP flow {src} -> {dst}:{port}")
            out.sendto(payload, (dst, port))
    except OSError:
        pass

def handle_tcp(conn, addr):
    """SOCKS5 control path with a read buffer: bytes after the CONNECT request
    (e.g. a coalesced TLS ClientHello) are forwarded verbatim to the remote."""
    try:
        conn.settimeout(15)
        buf = b""

        def need(n):
            nonlocal buf
            while len(buf) < n:
                d = conn.recv(65536)
                if not d:
                    return False
                buf += d
            return True

        if not need(2) or buf[0] != 5:
            return
        nm = buf[1]
        buf = buf[2:]
        if not need(nm):
            return
        buf = buf[nm:]
        conn.sendall(b"\x05\x00")  # no auth required

        if not need(4):
            return
        cmd = buf[1]
        if cmd == 3:  # UDP ASSOCIATE -> fixed-port relay
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(HOST) +
                         struct.pack(">H", UDP_PORT))
            log(f"UDP ASSOCIATE from {addr}")
            try:
                while conn.recv(65536):
                    pass
            except OSError:
                pass
            return
        if cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = buf[3]
        if atyp == 1:
            if not need(10):
                return
        elif atyp == 3:
            if not need(5) or not need(5 + buf[4] + 2):
                return
        elif atyp == 4:
            if not need(22):
                return
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        key = parse_atyp(buf, 3)
        if not key:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        dst, port, off = key
        leftover = buf[off:]  # request may share a segment with TLS ClientHello
        buf = b""
        try:
            remote = socket.create_connection((dst, port), timeout=10)
        except OSError as e:
            log(f"CONNECT {dst}:{port} FAIL {e}")
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        conn.settimeout(None)
        log(f"CONNECT {dst}:{port} OK")
        if leftover:
            remote.sendall(leftover)
        t = threading.Thread(target=pipe, args=(conn, remote), daemon=True)
        t.start()
        pipe(remote, conn)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

def _read_http_head(conn):
    """Return (request_line, header_lines, rest_bytes) or None on EOF/oversize."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = conn.recv(65536)
        if not d:
            return None
        buf += d
        if len(buf) > 1024 * 1024:
            return None
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    if not lines:
        return None
    return lines[0].decode("latin1"), lines[1:], rest


def _body_len(headers):
    for line in headers:
        if line.lower().startswith(b"content-length:"):
            try:
                return max(0, int(line.split(b":", 1)[1].strip()))
            except ValueError:
                return 0
    return 0


def handle_http(conn, addr):
    """Minimal HTTP proxy: CONNECT tunneling + absolute-form forwarding."""
    try:
        conn.settimeout(15)
        parsed = _read_http_head(conn)
        if not parsed:
            return
        req_line, headers, rest = parsed
        parts = req_line.split(" ")
        if len(parts) < 3:
            return
        method, target, version = parts[0], parts[1], parts[2]

        if method.upper() == "CONNECT":
            if ":" not in target:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            host, port = target.rsplit(":", 1)
            port = int(port)
        else:
            if target.startswith("http://"):
                u = urlsplit(target)
                host = u.hostname
                port = u.port or 80
                origin = u.path or "/"
                if u.query:
                    origin += "?" + u.query
            else:
                host = None
                for line in headers:
                    if line.lower().startswith(b"host:"):
                        hv = line.split(b":", 1)[1].strip().decode("latin1")
                        host = hv.rsplit(":", 1)[0] if ":" in hv else hv
                        break
                port = 80
                origin = target
            if not host:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return

        need = _body_len(headers)
        while len(rest) < need:
            more = conn.recv(65536)
            if not more:
                break
            rest += more
        body, _ = rest[:need], rest[need:]

        try:
            remote = socket.create_connection((host, port), timeout=10)
        except OSError as e:
            log(f"HTTP CONNECT {host}:{port} FAIL {e}")
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return

        if method.upper() == "CONNECT":
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            log(f"HTTP CONNECT {host}:{port} OK")
        else:
            netloc = host if port == 80 else f"{host}:{port}"
            out = [f"{method} {origin} {version}".encode("latin1")]
            seen_host = False
            for line in headers:
                if line.lower().startswith(b"host:"):
                    out.append(f"Host: {netloc}".encode("latin1"))
                    seen_host = True
                else:
                    out.append(line)
            if not seen_host:
                out.append(f"Host: {netloc}".encode("latin1"))
            out.append(b"")
            remote.sendall(b"\r\n".join(out) + body)
            log(f"HTTP {method} {netloc}{origin} OK")

        conn.settimeout(None)
        threading.Thread(target=pipe, args=(conn, remote), daemon=True).start()
        pipe(remote, conn)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def http_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, HTTP_PORT))
    srv.listen(64)
    log(f"LAB HTTP PROXY READY {HOST}:{HTTP_PORT}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_http, args=(conn, addr), daemon=True).start()


def main():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((HOST, UDP_PORT))
    threading.Thread(target=udp_worker, args=(udp,), daemon=True).start()
    threading.Thread(target=http_listener, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, TCP_PORT))
    srv.listen(64)
    log(f"LAB PROXY READY  SOCKS5 {HOST}:{TCP_PORT}  HTTP {HOST}:{HTTP_PORT}  UDP {HOST}:{UDP_PORT}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_tcp, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()
