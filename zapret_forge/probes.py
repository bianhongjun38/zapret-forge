"""Multi-protocol active prober bound strictly to the physical NIC (skipping Clash/Mihomo TUN)."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import struct
import time
from typing import Any


def detect_physical_source_ip(target_host: str = "223.5.5.5") -> str | None:
    """Detect local physical interface IPv4, skipping virtual TUN/fake-ip ranges (198.18/15, 172.19/16, 127/8)."""
    candidates: list[str] = []
    # Prefer probing a domestic IP first so routing table picks physical NIC even when TUN is default route
    for probe_ip in ("223.5.5.5", "114.114.114.114", "119.29.29.29", target_host):
        if not probe_ip:
            continue
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            s.connect((probe_ip, 53))
            ip = s.getsockname()[0]
            s.close()
            if ip and ip not in candidates:
                candidates.append(ip)
        except OSError:
            pass

    # Also enumerate hostname addresses as fallback
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and ip not in candidates:
                candidates.append(ip)
    except OSError:
        pass

    def is_virtual(ip_str: str) -> bool:
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return True
        if addr.is_loopback or addr.is_link_local:
            return True
        # Clash / Mihomo / sing-box standard TUN subnets
        if addr in ipaddress.IPv4Network("198.18.0.0/15"):
            return True
        if addr in ipaddress.IPv4Network("172.19.0.0/16"):
            return True
        if addr in ipaddress.IPv4Network("172.18.0.0/16"):
            return True
        if addr in ipaddress.IPv4Network("100.64.0.0/10") and ip_str.endswith(".1"):
            return True
        return False

    for ip in candidates:
        if not is_virtual(ip):
            return ip
    return candidates[0] if candidates else None


def _connect_bound(
    host: str,
    port: int,
    timeout: float = 4.0,
    src_ip: str | None = None,
) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if src_ip:
            try:
                sock.bind((src_ip, 0))
            except OSError:
                pass
        sock.connect((host, port))
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def probe_tls(
    host: str,
    port: int,
    *,
    sni: str = "",
    expected_fp: str = "",
    timeout: float = 4.5,
    src_ip: str | None = None,
) -> dict[str, Any]:
    """Perform TCP + TLS handshake with optional SHA-256 leaf cert pinning.

    Explicitly separates SYN_TIMEOUT (TCP connect timeout / IP cooldown) from
    DPI_FAIL (TLS handshake reset/EOF) and CERT_MISMATCH to prevent strategy self-poisoning.
    """
    t0 = time.perf_counter()
    sock: socket.socket | None = None
    try:
        try:
            sock = _connect_bound(host, port, timeout=timeout, src_ip=src_ip)
        except Exception as exc:
            return {
                "ok": False,
                "state": "SYN_TIMEOUT",
                "mode": "tls",
                "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": f"SYN_TIMEOUT:{type(exc).__name__}:{exc}",
            }

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=sni or host) as ssock:
            ssock.settimeout(timeout)
            cert_der = ssock.getpeercert(binary_form=True) or b""
            fp = hashlib.sha256(cert_der).hexdigest() if cert_der else ""
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if expected_fp and fp.lower() != expected_fp.lower().replace(":", ""):
                return {
                    "ok": False,
                    "state": "CERT_MISMATCH",
                    "mode": "tls",
                    "rtt_ms": rtt_ms,
                    "error": f"CERT_MISMATCH({fp[:16]})",
                    "cert_sha256": fp,
                }
            return {
                "ok": True,
                "state": "OK",
                "mode": "tls",
                "rtt_ms": rtt_ms,
                "error": "",
                "tls_version": ssock.version() or "",
                "cert_sha256": fp,
            }
    except Exception as exc:
        return {
            "ok": False,
            "state": "DPI_FAIL",
            "mode": "tls",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": f"TLS_FAIL:{type(exc).__name__}:{exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_http(
    host: str,
    port: int,
    *,
    http_host: str = "",
    path: str = "/",
    ws_upgrade: bool = False,
    prepend_crlf: bool = False,
    timeout: float = 4.0,
    src_ip: str | None = None,
) -> dict[str, Any]:
    """Perform plain HTTP or WebSocket Upgrade probe and detect DPI RST or 302 hijack."""
    t0 = time.perf_counter()
    sock: socket.socket | None = None
    hdr_host = http_host or host
    clean_path = path or "/"
    if any(ch in hdr_host or ch in clean_path for ch in ("\r", "\n", "\x00")):
        return {"ok": False, "state": "DPI_FAIL", "mode": "http", "rtt_ms": 0.0, "error": "INVALID_HEADER_CHARS"}
    try:
        try:
            sock = _connect_bound(host, port, timeout=timeout, src_ip=src_ip)
        except Exception as exc:
            return {
                "ok": False,
                "state": "SYN_TIMEOUT",
                "mode": "http",
                "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": f"SYN_TIMEOUT:{type(exc).__name__}:{exc}",
            }
        prefix = "\r\n" if prepend_crlf else ""
        if ws_upgrade:
            req = (
                f"{prefix}GET {path or '/'} HTTP/1.1\r\n"
                f"Host: {hdr_host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"User-Agent: Mozilla/5.0\r\n\r\n"
            ).encode("ascii")
        else:
            req = (
                f"{prefix}GET {path or '/'} HTTP/1.1\r\n"
                f"Host: {hdr_host}\r\n"
                f"Connection: close\r\n"
                f"User-Agent: Mozilla/5.0\r\n\r\n"
            ).encode("ascii")
        sock.sendall(req)
        raw = sock.recv(2048)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if not raw:
            return {"ok": False, "state": "DPI_FAIL", "mode": "http", "rtt_ms": rtt_ms, "error": "EMPTY_EOF"}
        text = raw.decode("latin-1", errors="replace")
        status_line = text.splitlines()[0] if text.splitlines() else ""
        code = 0
        parts = status_line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            code = int(parts[1])
        # Detect obvious captive portal / DPI redirect to a foreign host
        if code in (301, 302, 307):
            for line in text.splitlines()[1:]:
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[1].strip().lower()
                    if any(k in loc for k in ("captive", "portal", "block", "warning", "172.", "10.")):
                        return {
                            "ok": False,
                            "state": "DPI_FAIL",
                            "mode": "http",
                            "rtt_ms": rtt_ms,
                            "status_code": code,
                            "error": f"DPI_REDIRECT:{loc[:80]}",
                        }
        if ws_upgrade:
            ok = code == 101
            err = "" if ok else f"WS_STATUS_{code}"
        else:
            ok = 100 <= code < 500
            err = "" if ok else f"HTTP_STATUS_{code}"
        return {
            "ok": ok,
            "state": "OK" if ok else "DPI_FAIL",
            "mode": "http",
            "rtt_ms": rtt_ms,
            "status_code": code,
            "error": err,
        }
    except Exception as exc:
        return {
            "ok": False,
            "state": "DPI_FAIL",
            "mode": "http",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": f"HTTP_FAIL:{type(exc).__name__}:{exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_tcp_raw(
    host: str,
    port: int,
    *,
    send_probe_bytes: bool = True,
    timeout: float = 3.5,
    src_ip: str | None = None,
) -> dict[str, Any]:
    """Probe non-TLS / unknown-payload TCP (SS / SS-2022 / VMess / Mieru / custom binary).

    Verifies TCP handshake AND checks that sending initial non-TLS bytes does NOT elicit
    an immediate DPI RST (connection reset within 350ms).
    """
    t0 = time.perf_counter()
    sock: socket.socket | None = None
    try:
        try:
            sock = _connect_bound(host, port, timeout=timeout, src_ip=src_ip)
        except Exception as exc:
            return {
                "ok": False,
                "state": "SYN_TIMEOUT",
                "mode": "tcp",
                "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": f"SYN_TIMEOUT:{type(exc).__name__}:{exc}",
            }
        connect_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if send_probe_bytes:
            # 32 pseudo-random-looking high-entropy bytes (mimics SS/VMess/Mieru header)
            probe_bytes = bytes((i * 73 + 41) & 0xFF for i in range(32))
            sock.sendall(probe_bytes)
            sock.settimeout(0.35)
            try:
                resp = sock.recv(64)
                _ = resp
            except socket.timeout:
                pass
            except ConnectionResetError as exc:
                return {
                    "ok": False,
                    "state": "DPI_FAIL",
                    "mode": "tcp",
                    "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "error": f"TCP_DPI_RST:{exc}",
                }
        return {
            "ok": True,
            "state": "OK",
            "mode": "tcp",
            "rtt_ms": connect_ms,
            "error": "",
        }
    except Exception as exc:
        return {
            "ok": False,
            "state": "DPI_FAIL",
            "mode": "tcp",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": f"TCP_FAIL:{type(exc).__name__}:{exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_socks5(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    mode: str = "tls",
    sni: str = "",
    expected_fp: str = "",
    http_host: str = "",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """End-to-end probe through local ByeDPI / SpoofDPI SOCKS5 proxy."""
    t0 = time.perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        # SOCKS5 greeting (no-auth)
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            return {"ok": False, "mode": f"socks5+{mode}", "rtt_ms": 0.0, "error": f"SOCKS5_AUTH:{greeting!r}"}

        # SOCKS5 CONNECT
        try:
            ip_bytes = socket.inet_aton(target_host)
            addr_part = b"\x01" + ip_bytes
        except OSError:
            host_b = target_host.encode("idna")
            addr_part = b"\x03" + bytes([len(host_b)]) + host_b
        req = b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port)
        sock.sendall(req)
        rep = sock.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            code = rep[1] if len(rep) >= 2 else -1
            return {
                "ok": False,
                "mode": f"socks5+{mode}",
                "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": f"SOCKS5_CONNECT_FAIL:{code}",
            }

        if mode == "tls":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(sock, server_hostname=sni or target_host) as ssock:
                ssock.settimeout(timeout)
                cert_der = ssock.getpeercert(binary_form=True) or b""
                fp = hashlib.sha256(cert_der).hexdigest() if cert_der else ""
                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                if expected_fp and fp.lower() != expected_fp.lower().replace(":", ""):
                    return {"ok": False, "mode": "socks5+tls", "rtt_ms": rtt_ms, "error": "CERT_MISMATCH"}
                return {"ok": True, "mode": "socks5+tls", "rtt_ms": rtt_ms, "error": ""}
        elif mode == "http":
            hdr = http_host or target_host
            if any(ch in hdr for ch in ("\r", "\n", "\x00")):
                return {"ok": False, "mode": "socks5+http", "rtt_ms": 0.0, "error": "INVALID_HEADER_CHARS"}
            sock.sendall(
                f"GET / HTTP/1.1\r\nHost: {hdr}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            raw = sock.recv(1024)
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            ok = raw.startswith(b"HTTP/")
            return {"ok": ok, "mode": "socks5+http", "rtt_ms": rtt_ms, "error": "" if ok else "BAD_HTTP"}
        else:
            connect_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            probe_bytes = bytes((i * 73 + 41) & 0xFF for i in range(32))
            sock.sendall(probe_bytes)
            sock.settimeout(0.35)
            try:
                sock.recv(64)
            except socket.timeout:
                pass
            except ConnectionResetError as exc:
                return {"ok": False, "mode": "socks5+tcp", "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": f"TCP_DPI_RST:{exc}"}
            return {"ok": True, "mode": "socks5+tcp", "rtt_ms": connect_ms, "error": ""}
    except Exception as exc:
        return {
            "ok": False,
            "mode": f"socks5+{mode}",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": f"SOCKS5_FAIL:{type(exc).__name__}:{exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_canary(canary: dict[str, Any], src_ip: str | None = None) -> dict[str, Any]:
    """Dispatch canary dict to the right protocol prober."""
    mode = canary.get("probe_mode", "tls")
    host = str(canary.get("host", "")).strip()
    port = int(canary.get("port", 443))
    if not host:
        return {"ok": False, "mode": mode, "rtt_ms": 0.0, "error": "EMPTY_HOST"}

    if mode == "tls":
        res = probe_tls(
            host,
            port,
            sni=str(canary.get("sni", "")),
            expected_fp=str(canary.get("expected_cert_sha256", "")),
            src_ip=src_ip,
        )
    elif mode == "http":
        res = probe_http(
            host,
            port,
            http_host=str(canary.get("http_host", "")),
            path=str(canary.get("http_path", "/")),
            ws_upgrade=bool(canary.get("ws_upgrade", False)),
            prepend_crlf=bool(canary.get("prepend_crlf", False)),
            src_ip=src_ip,
        )
    else:
        res = probe_tcp_raw(host, port, src_ip=src_ip)

    res["id"] = canary.get("id", f"{host}:{port}")
    res["name"] = canary.get("name", res["id"])
    res["host"] = host
    res["port"] = port
    return res
