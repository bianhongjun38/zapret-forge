"""Smart Blockcheck — Isolated Multi-Protocol Strategy Benchmark & Auto-Optimizer.

Inspired by bol-van/blockcheck2 (v1.0.6 COVERAGE scoring & --wf-raw-filter isolation)
and AloofLibra/zator:
- Privileged Mode (Admin): launches isolated `winws2.exe --wf-raw-filter=... --wf-priority=2000`
  targeted ONLY at benchmark target IP(s) so your live internet/production winws2 is NEVER interrupted!
- Non-Elevated Mode (Standard User): benchmarks live user-space `ByeDPI (ciadpi.exe)` strategy
  variants on an ephemeral local SOCKS5 port AND runs live baseline probes on the physical NIC!
- Ranks strategies by multi-protocol COVERAGE -> pass rate -> p50 RTT -> stealth rating,
  and auto-forges a top-N orthogonal `circular` chain ready for 1-click apply!
"""

from __future__ import annotations

import ctypes
import datetime
import ipaddress
import socket
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import resolve_path
from .engines import is_readable_file
from .probes import detect_physical_source_ip, probe_canary, probe_socks5
from .strategies import STRATEGY_VAULT, compile_winws2_args, get_strategy


def is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _score_result(passed: int, total: int, rtts: list[float], stealth: int) -> float:
    if total <= 0 or passed <= 0:
        return 0.0
    coverage = passed / total
    p50 = statistics.median(rtts) if rtts else 999.0
    latency_bonus = max(0.0, 25.0 - min(p50, 500.0) / 20.0)
    return round(coverage * 70.0 + latency_bonus + stealth * 1.0, 1)


def _build_raw_filter(targets: list[dict[str, Any]]) -> str:
    """Build WinDivert --wf-raw-filter targeting ONLY validated IPv4 addresses & ports."""
    clauses: list[str] = []
    for t in targets:
        host = str(t.get("host", "")).strip()
        try:
            ip_obj = ipaddress.IPv4Address(host)
            port = int(t.get("port", 443))
        except (ValueError, TypeError):
            continue
        if not (1 <= port <= 65535):
            continue
        clauses.append(f"(ip.DstAddr == {ip_obj} and tcp.DstPort == {port})")
    if not clauses:
        return "false"
    return "outbound and (" + " or ".join(clauses) + ")"


def benchmark_byedpi_strategies(
    cfg: dict[str, Any],
    root: Path,
    targets: list[dict[str, Any]],
    *,
    strategy_ids: list[str] | None = None,
    trials: int = 2,
) -> dict[str, Any]:
    """Non-elevated user-space ByeDPI strategy benchmark on ephemeral SOCKS5 port."""
    ciadpi_exe = resolve_path(root, cfg["paths"]["ciadpi_exe"])
    if not is_readable_file(ciadpi_exe):
        return {
            "mode": "byedpi-isolated",
            "ok": False,
            "error": f"ciadpi.exe not readable at {ciadpi_exe}",
            "results": [],
        }

    src_ip = detect_physical_source_ip()
    ids = strategy_ids or [
        sid for sid, sp in STRATEGY_VAULT.items() if sp.transport == "tcp" and sp.byedpi_args
    ]
    rows: list[dict[str, Any]] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    for sid in ids:
        spec = get_strategy(sid)
        port = _pick_ephemeral_port()
        cmd = [str(ciadpi_exe), "--ip", "127.0.0.1", "--port", str(port)]
        if src_ip:
            cmd.extend(["--conn-ip", src_ip])
        cmd.extend(spec.byedpi_args)
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(ciadpi_exe.parent),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            time.sleep(0.25)
            passed = 0
            total = 0
            rtts: list[float] = []
            per_target: list[dict[str, Any]] = []
            for t in targets:
                t_ok = 0
                t_rtts: list[float] = []
                last_err = ""
                for _ in range(trials):
                    total += 1
                    r = probe_socks5(
                        "127.0.0.1",
                        port,
                        str(t["host"]),
                        int(t["port"]),
                        mode=str(t.get("probe_mode", "tls")),
                        sni=str(t.get("sni", "")),
                        expected_fp=str(t.get("expected_cert_sha256", "")),
                        http_host=str(t.get("http_host", "")),
                        timeout=4.0,
                    )
                    if r["ok"]:
                        passed += 1
                        t_ok += 1
                        rtts.append(float(r["rtt_ms"]))
                        t_rtts.append(float(r["rtt_ms"]))
                    else:
                        last_err = r.get("error", "FAIL")
                per_target.append(
                    {
                        "id": t.get("id", f"{t['host']}:{t['port']}"),
                        "mode": t.get("probe_mode", "tls"),
                        "passed": t_ok,
                        "trials": trials,
                        "p50_ms": round(statistics.median(t_rtts), 1) if t_rtts else None,
                        "last_error": last_err,
                    }
                )
            score = _score_result(passed, total, rtts, spec.stealth_rating)
            rows.append(
                {
                    "strategy_id": sid,
                    "name": spec.name,
                    "origin": spec.origin,
                    "protocols": list(spec.protocols),
                    "passed": passed,
                    "total": total,
                    "coverage_pct": round((passed / total) * 100.0, 1) if total else 0.0,
                    "p50_ms": round(statistics.median(rtts), 1) if rtts else None,
                    "score": score,
                    "per_target": per_target,
                    "byedpi_args": " ".join(spec.byedpi_args),
                }
            )
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    rows.sort(key=lambda x: (x["score"], x["coverage_pct"], -(x["p50_ms"] or 9999.0)), reverse=True)
    recommended_chain = [r["strategy_id"] for r in rows if r["coverage_pct"] >= 50.0][:4]
    return {
        "mode": "byedpi-isolated",
        "ok": True,
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "targets_tested": len(targets),
        "trials_per_target": trials,
        "results": rows,
        "recommended_circular_chain": recommended_chain,
    }


def benchmark_winws2_isolated(
    cfg: dict[str, Any],
    root: Path,
    targets: list[dict[str, Any]],
    *,
    strategy_ids: list[str] | None = None,
    trials: int = 2,
    ttl_override: int | None = None,
) -> dict[str, Any]:
    """Privileged isolated winws2 benchmark using --wf-raw-filter + --wf-priority=2000.

    Does NOT stop or disturb your live production winws2 process!
    """
    if not is_windows_admin():
        return {
            "mode": "winws2-isolated",
            "ok": False,
            "needs_admin": True,
            "error": "WinDivert isolated benchmark requires Administrator PowerShell (use byedpi-isolated mode for standard user).",
            "results": [],
        }

    winws2_exe = resolve_path(root, cfg["paths"]["winws2_exe"])
    if not is_readable_file(winws2_exe):
        return {
            "mode": "winws2-isolated",
            "ok": False,
            "error": f"winws2.exe not readable at {winws2_exe}",
            "results": [],
        }

    src_ip = detect_physical_source_ip()
    raw_filter = _build_raw_filter(targets)
    target_ips = sorted({str(t["host"]).strip() for t in targets if str(t.get("host", "")).strip()})
    ids = strategy_ids or [sid for sid, sp in STRATEGY_VAULT.items() if sp.transport == "tcp"]
    rows: list[dict[str, Any]] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    for sid in ids:
        spec = get_strategy(sid)
        proc: subprocess.Popen[bytes] | None = None
        try:
            args = compile_winws2_args(
                cfg,
                root,
                override_strategy_id=sid,
                raw_filter=raw_filter,
                ttl_override=ttl_override,
                extra_target_ips=target_ips,
                allow_empty_sets=True,
            )
            proc = subprocess.Popen(
                [str(winws2_exe), *args],
                cwd=str(winws2_exe.parent),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=creationflags,
            )
            time.sleep(0.55)
            if proc.poll() is not None:
                err_txt = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace")[-220:]
                rows.append(
                    {
                        "strategy_id": sid,
                        "name": spec.name,
                        "origin": spec.origin,
                        "protocols": list(spec.protocols),
                        "passed": 0,
                        "total": len(targets) * trials,
                        "coverage_pct": 0.0,
                        "p50_ms": None,
                        "score": 0.0,
                        "error": f"winws2 rc={proc.returncode}: {err_txt}",
                        "per_target": [],
                    }
                )
                continue

            passed = 0
            total = 0
            rtts: list[float] = []
            per_target: list[dict[str, Any]] = []
            for t in targets:
                t_ok = 0
                t_rtts: list[float] = []
                last_err = ""
                for _ in range(trials):
                    total += 1
                    r = probe_canary(t, src_ip=src_ip)
                    if r["ok"]:
                        passed += 1
                        t_ok += 1
                        rtts.append(float(r["rtt_ms"]))
                        t_rtts.append(float(r["rtt_ms"]))
                    else:
                        last_err = r.get("error", "FAIL")
                per_target.append(
                    {
                        "id": t.get("id", f"{t['host']}:{t['port']}"),
                        "mode": t.get("probe_mode", "tls"),
                        "passed": t_ok,
                        "trials": trials,
                        "p50_ms": round(statistics.median(t_rtts), 1) if t_rtts else None,
                        "last_error": last_err,
                    }
                )

            score = _score_result(passed, total, rtts, spec.stealth_rating)
            rows.append(
                {
                    "strategy_id": sid,
                    "name": spec.name,
                    "origin": spec.origin,
                    "protocols": list(spec.protocols),
                    "passed": passed,
                    "total": total,
                    "coverage_pct": round((passed / total) * 100.0, 1) if total else 0.0,
                    "p50_ms": round(statistics.median(rtts), 1) if rtts else None,
                    "score": score,
                    "per_target": per_target,
                }
            )
        finally:
            if proc:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                if proc.stderr:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass

    rows.sort(key=lambda x: (x["score"], x["coverage_pct"], -(x["p50_ms"] or 9999.0)), reverse=True)
    recommended_chain = [r["strategy_id"] for r in rows if r["coverage_pct"] >= 50.0][:4]
    return {
        "mode": "winws2-isolated",
        "ok": True,
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "physical_source_ip": src_ip,
        "raw_filter": raw_filter,
        "targets_tested": len(targets),
        "trials_per_target": trials,
        "results": rows,
        "recommended_circular_chain": recommended_chain,
    }


def run_smart_benchmark(
    cfg: dict[str, Any],
    root: Path,
    *,
    targets: list[dict[str, Any]] | None = None,
    mode: str = "auto",  # auto | winws2 | byedpi | direct
    strategy_ids: list[str] | None = None,
    trials: int = 2,
    ttl_override: int | None = None,
) -> dict[str, Any]:
    """Unified Smart Blockcheck dispatcher with graceful fallback when non-elevated."""
    use_targets = targets or [c for c in cfg.get("canaries", []) if c.get("host") and c.get("host") != "203.0.113.10"]
    if not use_targets:
        return {
            "mode": mode,
            "ok": False,
            "error": "No real benchmark targets configured (add canaries or pass --target host:port:mode).",
            "results": [],
        }

    if mode == "winws2" or (mode == "auto" and is_windows_admin()):
        return benchmark_winws2_isolated(
            cfg,
            root,
            use_targets,
            strategy_ids=strategy_ids,
            trials=trials,
            ttl_override=ttl_override,
        )

    if mode == "byedpi" or mode == "auto":
        ciadpi_exe = resolve_path(root, cfg["paths"]["ciadpi_exe"])
        if is_readable_file(ciadpi_exe):
            return benchmark_byedpi_strategies(
                cfg,
                root,
                use_targets,
                strategy_ids=strategy_ids,
                trials=trials,
            )

    # Direct physical-NIC baseline probe (verifies currently active system DPI engine)
    src_ip = detect_physical_source_ip()
    direct_rows = [probe_canary(t, src_ip=src_ip) for t in use_targets]
    ok_cnt = sum(1 for r in direct_rows if r["ok"])
    return {
        "mode": "direct-baseline",
        "ok": True,
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "physical_source_ip": src_ip,
        "targets_tested": len(use_targets),
        "passed": ok_cnt,
        "results": direct_rows,
        "note": "Run in Administrator PowerShell for isolated winws2 --wf-raw-filter matrix benchmark, or place ciadpi.exe in bin/byedpi/ for user-space benchmark.",
    }
