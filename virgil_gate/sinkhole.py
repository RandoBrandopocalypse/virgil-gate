"""Network sinkhole that shares a network namespace with one sample container.

The container is started with ``--network=none`` and ``NET_ADMIN``. This program
adds a dummy interface and default routes, redirects TCP and UDP on both stacks
to local listeners, and drops every other non-loopback packet so it can be
counted. Each accepted connection is one JSON line on stdout. On SIGTERM it
prints the drop counters and a final flush line.

The ready line says whether IPv6 is ``on``, ``disabled``, or ``unobservable``.
The host does not attest a run unless it is ``on``. A setup failure is an
``error`` line and no ``ready`` line.

This does not decide a verdict. The host stops the container and reads
``docker logs``.
"""
from __future__ import annotations

import json
import signal
import socket
import struct
import subprocess
import sys
import threading

_TCP_PORT = 2500
_UDP_PORT = 2500
_DNS_PORT = 53
_LOCK = threading.Lock()
_STOP = threading.Event()
_IPV6_STATE = "unobservable"


def _emit(payload: dict) -> None:
    line = json.dumps(payload, separators=(",", ":"))
    with _LOCK:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _run(argv: list[str]) -> str:
    proc = subprocess.run(argv, check=False, capture_output=True, shell=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(detail[:180] or " ".join(argv))
    return (proc.stdout or b"").decode("utf-8", "replace")


def _ipv6_state() -> str:
    """``on`` only when the kernel says IPv6 is enabled. Anything else is not observable."""
    try:
        value = open("/proc/sys/net/ipv6/conf/all/disable_ipv6", encoding="utf-8").read().strip()
    except OSError:
        return "unobservable"
    if value == "0":
        return "on"
    if value == "1":
        return "disabled"
    return "unobservable"


def _allow_unprivileged_icmp() -> None:
    for path in ("/proc/sys/net/ipv4/ping_group_range", "/proc/sys/net/ipv6/ping_group_range"):
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("0 2147483647\n")
        except OSError:
            continue


def _setup_network() -> None:
    global _IPV6_STATE
    _IPV6_STATE = _ipv6_state()
    _allow_unprivileged_icmp()
    _run(["ip", "link", "add", "dummy0", "type", "dummy"])
    # addrgenmode is an IPv6 option. It is set only when IPv6 is on, and before
    # the link comes up, so the kernel does not send a router solicitation.
    # When IPv6 is off the command fails and would hide that state.
    if _IPV6_STATE == "on":
        _run(["ip", "link", "set", "dummy0", "addrgenmode", "none"])
    _run(["ip", "link", "set", "dummy0", "up"])
    _run(["ip", "addr", "add", "169.254.0.1/32", "dev", "dummy0"])
    _run(["ip", "route", "add", "default", "dev", "dummy0"])
    _redirect("iptables", "127.0.0.0/8")
    _run(["iptables", "-A", "OUTPUT", "!", "-o", "lo", "-j", "DROP"])
    if _IPV6_STATE == "on":
        _run(["ip", "-6", "addr", "add", "fd00::1/128", "dev", "dummy0"])
        _run(["ip", "-6", "route", "add", "default", "dev", "dummy0"])
        _redirect("ip6tables", "::1/128")
        _run(["ip6tables", "-A", "OUTPUT", "!", "-o", "lo", "-j", "DROP"])
    try:
        with open("/etc/resolv.conf", "w", encoding="utf-8") as handle:
            handle.write("nameserver 127.0.0.1\n")
    except OSError:
        pass


def _redirect(tool: str, local: str) -> None:
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-d", local, "-j", "RETURN"])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "REDIRECT", "--to-ports", str(_TCP_PORT)])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(_DNS_PORT)])
    _run([tool, "-t", "nat", "-A", "OUTPUT", "-p", "udp", "-j", "REDIRECT", "--to-ports", str(_UDP_PORT)])


def _drop_packets(tool: str) -> int:
    text = _run([tool, "-nvx", "-L", "OUTPUT"])
    total: int | None = None
    for line in text.splitlines():
        if "DROP" not in line:
            continue
        parts = line.split()
        if not parts or not parts[0].isdigit():
            continue
        count = int(parts[0])
        total = count if total is None else total + count
    if total is None:
        raise RuntimeError(f"{tool} has no DROP counter")
    return total


def _original_dst(conn: socket.socket) -> tuple[str, int]:
    try:
        raw = conn.getsockopt(socket.IPPROTO_IPV6, 80, 64)
    except OSError:
        raw = b""
    if len(raw) >= 24:
        port = struct.unpack("!H", raw[2:4])[0]
        addr = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        if addr not in {"::", ""}:
            return addr, port
    try:
        raw4 = conn.getsockopt(socket.SOL_IP, 80, 16)
    except OSError:
        return "", 0
    if len(raw4) < 8:
        return "", 0
    port = struct.unpack("!H", raw4[2:4])[0]
    return socket.inet_ntoa(raw4[4:8]), port


def _listen(kind: socket.SocketKind) -> socket.socket:
    family = socket.AF_INET6 if _IPV6_STATE == "on" else socket.AF_INET
    sock = socket.socket(family, kind)
    if _IPV6_STATE == "on":
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return sock


def _serve_tcp(server: socket.socket) -> None:
    server.listen(64)
    server.settimeout(0.5)
    while not _STOP.is_set():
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
    server.close()


def _serve_udp(sock: socket.socket, port: int, proto: str) -> None:
    sock.settimeout(0.5)
    while not _STOP.is_set():
        try:
            _payload, src = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            return
        _emit({"event": "attempt", "proto": proto, "src": src[0], "dst": "", "dport": port})
    sock.close()


def _on_stop(_signum: int, _frame: object) -> None:
    _STOP.set()


def _finish(nonce: str) -> None:
    try:
        payload = {
            "event": "counters",
            "nonce": nonce,
            "v4": _drop_packets("iptables"),
            "v6": 0 if _IPV6_STATE != "on" else _drop_packets("ip6tables"),
        }
        _emit(payload)
    except Exception:
        _emit({"event": "error", "detail": "COUNTERS"})
    _emit({"event": "flush", "nonce": nonce})


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or not args[0] or args[0].startswith("-"):
        return 2
    nonce = args[0]
    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    try:
        # Know whether IPv6 exists before the listeners bind.
        global _IPV6_STATE
        _IPV6_STATE = _ipv6_state()
        host = "::" if _IPV6_STATE == "on" else "0.0.0.0"
        tcp = _listen(socket.SOCK_STREAM)
        udp = _listen(socket.SOCK_DGRAM)
        dns = _listen(socket.SOCK_DGRAM)
        tcp.bind((host, _TCP_PORT))
        udp.bind((host, _UDP_PORT))
        dns.bind((host, _DNS_PORT))
        threads = [
            threading.Thread(target=_serve_tcp, args=(tcp,), daemon=True),
            threading.Thread(target=_serve_udp, args=(udp, _UDP_PORT, "udp"), daemon=True),
            threading.Thread(target=_serve_udp, args=(dns, _DNS_PORT, "dns"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        _setup_network()
    except Exception as exc:
        _emit({"event": "error", "detail": type(exc).__name__})
        return 1
    _emit({"event": "ready", "nonce": nonce, "ipv6": _IPV6_STATE})
    while not _STOP.is_set():
        _STOP.wait(0.2)
    _finish(nonce)
    return 0


if __name__ == "__main__":
    sys.exit(main())
