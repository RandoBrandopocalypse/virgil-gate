"""Network sinkhole that shares a network namespace with one sample container.

The container is started with ``--network=none`` and ``NET_ADMIN``. This program
adds a dummy interface and default routes, then redirects every TCP and UDP
packet to a local listener. Each attempt is one JSON line on stdout. A ready
line carrying the run nonce is printed only after the redirect is in place.

This does not decide a verdict. The host reads ``docker logs`` and decides.
"""
from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import threading

_TCP_PORT = 2500
_UDP_PORT = 2500
_DNS_PORT = 53
_LOCK = threading.Lock()


def _emit(payload: dict) -> None:
    line = json.dumps(payload, separators=(",", ":"))
    with _LOCK:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _run(argv: list[str]) -> None:
    proc = subprocess.run(argv, check=False, capture_output=True, shell=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(detail[:180] or " ".join(argv))


def _setup_network() -> None:
    _run(["ip", "link", "add", "dummy0", "type", "dummy"])
    _run(["ip", "link", "set", "dummy0", "up"])
    _run(["ip", "addr", "add", "169.254.0.1/32", "dev", "dummy0"])
    _run(["ip", "route", "add", "default", "dev", "dummy0"])
    ipv6 = True
    try:
        _run(["ip", "-6", "addr", "add", "fd00::1/128", "dev", "dummy0"])
        _run(["ip", "-6", "route", "add", "default", "dev", "dummy0"])
    except RuntimeError:
        ipv6 = False
    try:
        with open("/etc/resolv.conf", "w", encoding="utf-8") as handle:
            handle.write("nameserver 127.0.0.1\n")
    except OSError:
        pass
    _redirect("iptables")
    if ipv6:
        _redirect("ip6tables")


def _redirect(tool: str) -> None:
    local = "127.0.0.0/8" if tool == "iptables" else "::1/128"
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-d", local, "-j", "RETURN"])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "REDIRECT", "--to-ports", str(_TCP_PORT)])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(_DNS_PORT)])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "udp", "-j", "REDIRECT", "--to-ports", str(_UDP_PORT)])


def _original_dst(conn: socket.socket) -> tuple[str, int]:
    try:
        raw = conn.getsockopt(socket.SOL_IP, 80, 16)
    except OSError:
        return "", 0
    if len(raw) < 8:
        return "", 0
    port = struct.unpack("!H", raw[2:4])[0]
    addr = socket.inet_ntoa(raw[4:8])
    return addr, port


def _serve_tcp() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", _TCP_PORT))
    server.listen(64)
    server.settimeout(1.0)
    while True:
        try:
            conn, src = server.accept()
        except socket.timeout:
            continue
        except OSError:
            return
        try:
            dst, dport = _original_dst(conn)
            _emit({
                "event": "attempt",
                "proto": "tcp",
                "src": src[0],
                "dst": dst,
                "dport": dport,
            })
        finally:
            conn.close()


def _serve_udp(port: int, proto: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(1.0)
    while True:
        try:
            _payload, src = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            return
        _emit({"event": "attempt", "proto": proto, "src": src[0], "dst": "", "dport": port})


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or not args[0] or args[0].startswith("-"):
        return 2
    nonce = args[0]
    try:
        threads = [
            threading.Thread(target=_serve_tcp, daemon=True),
            threading.Thread(target=_serve_udp, args=(_UDP_PORT, "udp"), daemon=True),
            threading.Thread(target=_serve_udp, args=(_DNS_PORT, "dns"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        _setup_network()
    except Exception as exc:
        _emit({"event": "error", "detail": type(exc).__name__})
        return 1
    _emit({"event": "ready", "nonce": nonce})
    for thread in threads:
        thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
