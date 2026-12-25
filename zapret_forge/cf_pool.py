"""Multi-subnet (/16 & /24) WS-verified Cloudflare IP pool optimizer (physical NIC bound)."""

from __future__ import annotations

import concurrent.futures
import datetime
import ipaddress
import random
import socket
import time
from pathlib import Path
from typing import Any

from .config import atomic_write_json
from .probes import detect_physical_source_ip, probe_http

APAC_COLOS = {"HKG", "SIN", "NRT", "KIX", "TPE", "ICN", "SJC", "LAX", "SEA"}


def sample_cidr_candidates(ranges_file: Path, per_cidr: int = 4) -> list[str]:
    """Sample deterministic-safe random IPv4 candidates from Cloudflare official CIDRs."""
    if not ranges_file.exists():
        return []
    candidates: list[str] = []
    for raw in ranges_file.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.IPv4Network(line, strict=False)
        except ValueError:
            continue
        total = net.num_addresses
        if total <= 4:
            continue
        picks = min(per_cidr, max(1, total - 2))
        seen: set[int] = set()
        for _ in range(picks * 3):
            if len(seen) >= picks:
                break
            off = random.randint(1, total - 2)
            if off not in seen:
                seen.add(off)
                candidates.append(str(net.network_address + off))
    return candidates


def probe_cf_ip(
    ip: str,
    *,
    port: int = 8880,
    ws_host: str = "",
    ws_path: str = "/",
    src_ip: str | None = None,
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Test CF IP with leading-CRLF trace + optional real WebSocket Upgrade verification."""
    t0 = time.perf_counter()
    sock: socket.socket | None = None
    colo = "UNK"
    trace_ok = False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if src_ip:
            try:
                sock.bind((src_ip, 0))
            except OSError:
                pass
        sock.connect((ip, port))
        req = (
            b"\r\nGET /cdn-cgi/trace HTTP/1.1\r\n"
            b"Host: www.cloudflare.com\r\n"
            b"Connection: close\r\n"
            b"User-Agent: Mozilla/5.0\r\n\r\n"
        )
        sock.sendall(req)
        data = sock.recv(2048).decode("latin-1", errors="replace")
        for line in data.splitlines():
            if line.startswith("colo="):
                colo = line.split("=", 1)[1].strip().upper()
                trace_ok = True
                break
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if not trace_ok:
        return {"ip": ip, "port": port, "ok": False, "colo": colo, "rtt_ms": rtt_ms, "ws_ok": False}

    ws_ok = True
    if ws_host:
        w = probe_http(
            ip,
            port,
            http_host=ws_host,
            path=ws_path or "/",
            ws_upgrade=True,
            prepend_crlf=True,
            timeout=timeout + 0.5,
            src_ip=src_ip,
        )
        ws_ok = bool(w["ok"])
        if ws_ok:
            rtt_ms = float(w["rtt_ms"])

    return {
        "ip": ip,
        "port": port,
        "ok": trace_ok and ws_ok,
        "colo": colo,
        "rtt_ms": rtt_ms,
        "ws_ok": ws_ok,
        "apac": colo in APAC_COLOS,
    }


def spread_by_subnet(rows: list[dict[str, Any]], limit: int = 12) -> list[dict[str, Any]]:
    """Rank verified IPs prioritizing APAC POPs, low RTT, and /16 -> /24 subnet diversity."""
    good = [r for r in rows if r.get("ok")]
    good.sort(key=lambda r: (0 if r.get("apac") else 1, float(r.get("rtt_ms", 9999.0))))

    selected: list[dict[str, Any]] = []
    used_16: set[str] = set()
    used_24: set[str] = set()

    # Pass 1: distinct /16
    for r in good:
        p = r["ip"].split(".")
        s16, s24 = f"{p[0]}.{p[1]}", f"{p[0]}.{p[1]}.{p[2]}"
        if s16 not in used_16:
            used_16.add(s16)
            used_24.add(s24)
            selected.append(r)
            if len(selected) >= limit:
                return selected

    # Pass 2: distinct /24
    for r in good:
        if r in selected:
            continue
        p = r["ip"].split(".")
        s24 = f"{p[0]}.{p[1]}.{p[2]}"
        if s24 not in used_24:
            used_24.add(s24)
            selected.append(r)
            if len(selected) >= limit:
                return selected

    # Pass 3: fill remaining fastest
    for r in good:
        if r not in selected:
            selected.append(r)
            if len(selected) >= limit:
                break
    return selected


def refresh_cf_pool(
    ranges_file: Path,
    pool_out: Path,
    *,
    port: int = 8880,
    ws_host: str = "",
    ws_path: str = "/",
    per_cidr: int = 5,
    max_results: int = 12,
    extra_candidates: list[str] | None = None,
) -> dict[str, Any]:
    """Scan Cloudflare CIDRs from physical NIC and write diverse WS-verified pool JSON."""
    src_ip = detect_physical_source_ip()
    candidates = sample_cidr_candidates(ranges_file, per_cidr=per_cidr)
    if extra_candidates:
        for ip in extra_candidates:
            if ip not in candidates:
                candidates.insert(0, ip)

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [
            ex.submit(probe_cf_ip, ip, port=port, ws_host=ws_host, ws_path=ws_path, src_ip=src_ip)
            for ip in candidates
        ]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    ranked = spread_by_subnet(results, limit=max_results)
    payload = {
        "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "physical_source_ip": src_ip,
        "port": port,
        "ws_verified": bool(ws_host),
        "scanned": len(candidates),
        "passed": sum(1 for r in results if r["ok"]),
        "pool": ranked,
    }
    atomic_write_json(pool_out, payload)
    return payload
