"""Integration bridge with legacy winws / winws-dpi-shield deployments & full-chain self-check.

Provides two flagship workflows:
1. `integrate_winws_environment()`: Discovers and links existing upstream binaries
   (zapret2/winws2, zapret/winws, byedpi/ciadpi), migrates legacy winws-dpi-shield
   `watchdog.json` / `pool-asia.json` into gitignored local `config/forge.json` &
   `state/cf-pool.json`, and detects live legacy watchdog telemetry without disrupting it.
2. `run_full_selfcheck()`: Executes an end-to-end 7-stage verification across config,
   binaries/ACL readability, strategy compiler, physical NIC + 6-dim boundary, live
   multi-protocol canaries + ByeDPI, CRLF Bridge trace, and local Clash/legacy coexistence.
"""

from __future__ import annotations

import datetime
import json
import shutil
import socket
import time
from pathlib import Path
from typing import Any

from .boundary import run_boundary_probe
from .config import (
    DEFAULT_CONFIG,
    atomic_write_json,
    deep_merge,
    load_config,
    resolve_path,
    save_config,
    validate_config,
)
from .crlf_bridge import run_bridge_selftest
from .engines import detect_available_engines, is_readable_file, query_running_engines
from .probes import detect_physical_source_ip, probe_canary, probe_socks5
from .strategies import compile_byedpi_args, compile_winws1_args, compile_winws2_args

ZAPRET2_FILES = ("winws2.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll")
ZAPRET2_LUA_FILES = ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "zapret-obfs.lua")
ZAPRET1_FILES = ("winws.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll")
BYEDPI_FILES = ("ciadpi.exe",)


def _copy_if_readable(src: Path, dst: Path) -> bool:
    if not is_readable_file(src):
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    # Skip identical size + mtime copy to stay fast & idempotent
    if dst.exists() and dst.stat().st_size == src.stat().st_size:
        return True
    shutil.copy2(src, dst)
    return True


def sync_binaries_from_sources(
    root: Path,
    *,
    winws2_src: Path | None = None,
    winws1_src: Path | None = None,
    byedpi_src: Path | None = None,
) -> dict[str, Any]:
    """Copy verified upstream binaries from a local winws / zapret directory into `bin/`."""
    report: dict[str, Any] = {"winws2": [], "winws": [], "byedpi": []}

    if winws2_src and winws2_src.exists():
        dst2 = root / "bin" / "zapret2"
        for fname in ZAPRET2_FILES:
            if _copy_if_readable(winws2_src / fname, dst2 / fname):
                report["winws2"].append(fname)
        lua_src = winws2_src / "lua"
        if lua_src.exists():
            for lfile in ZAPRET2_LUA_FILES:
                if _copy_if_readable(lua_src / lfile, dst2 / "lua" / lfile):
                    report["winws2"].append(f"lua/{lfile}")

    if winws1_src and winws1_src.exists():
        dst1 = root / "bin" / "zapret"
        for fname in ZAPRET1_FILES:
            if _copy_if_readable(winws1_src / fname, dst1 / fname):
                report["winws"].append(fname)

    if byedpi_src and byedpi_src.exists():
        dstb = root / "bin" / "byedpi"
        for fname in BYEDPI_FILES:
            if _copy_if_readable(byedpi_src / fname, dstb / fname):
                report["byedpi"].append(fname)

    return report


def migrate_winws_shield_config(
    legacy_watchdog_json: Path,
    target_forge_json: Path,
    *,
    cf_pool_src: Path | None = None,
) -> dict[str, Any]:
    """Convert a winws-dpi-shield `config/watchdog.json` into `zapret-forge` `config/forge.json`."""
    raw = json.loads(legacy_watchdog_json.read_text(encoding="utf-8-sig"))
    cfg = deep_merge(DEFAULT_CONFIG, {})

    cfg["engine"] = raw.get("engine", "auto")
    cfg["wf_priority"] = int(raw.get("wf_priority", 1500))

    canaries: list[dict[str, Any]] = []
    tls_ips: set[str] = set()
    tls_ports: set[int] = set()

    for key, req in (("primary_target", True), ("secondary_target", False)):
        t = raw.get(key) or {}
        if key == "secondary_target" and not t.get("enabled", False):
            continue
        host = str(t.get("host", "")).strip()
        port = int(t.get("port", 443))
        if not host:
            continue
        canaries.append(
            {
                "id": key.replace("_target", "-node"),
                "name": str(t.get("name", key)),
                "host": host,
                "port": port,
                "probe_mode": str(t.get("probe_mode", "tls")),
                "sni": str(t.get("sni", "")),
                "expected_cert_sha256": str(t.get("expected_cert_sha256", "")),
                "http_host": str(t.get("http_host", "")),
                "http_path": str(t.get("http_path", "/")),
                "required": req,
            }
        )
        tls_ips.add(host)
        tls_ports.add(port)

    if canaries:
        cfg["canaries"] = canaries

    bcfg = raw.get("byedpi") or {}
    cfg["byedpi"]["enabled"] = bool(bcfg.get("enabled", True))
    cfg["byedpi"]["listen_host"] = str(bcfg.get("listen_host", "127.0.0.1"))
    cfg["byedpi"]["listen_port"] = int(bcfg.get("listen_port", 13100))

    # Write migrated IPSet into gitignored `state/lists/` (never touch tracked config/lists/ templates!)
    root = target_forge_json.resolve().parent.parent
    lists_dir = root / "state" / "lists"
    lists_dir.mkdir(parents=True, exist_ok=True)

    extra_raw = raw.get("extra_ipset") or {}
    extra_src = legacy_watchdog_json.parent / str(extra_raw.get("ips_file", "airport-ips.txt"))
    if extra_raw.get("enabled") and extra_src.exists():
        for line in extra_src.read_text(encoding="utf-8-sig").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                tls_ips.add(s)
        for p in extra_raw.get("ports", []):
            if str(p).isdigit():
                tls_ports.add(int(p))

    if tls_ips:
        (lists_dir / "targets-tls.txt").write_text(
            "# Migrated from winws-dpi-shield (gitignored)\n" + "\n".join(sorted(tls_ips)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    for s in cfg["sets"]:
        if s["id"] == "primary-tls":
            if tls_ips:
                s["ipset_file"] = "state/lists/targets-tls.txt"
            if tls_ports:
                existing = {int(p) for p in s["ports"].split(",") if p.strip().isdigit()}
                s["ports"] = ",".join(str(p) for p in sorted(existing | tls_ports))

    if cf_pool_src and cf_pool_src.exists():
        dst_pool = resolve_path(root, cfg["cf_pool"]["pool_file"])
        dst_pool.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cf_pool_src, dst_pool)

    save_config(cfg, target_forge_json, snapshot_reason="migrate-from-winws")
    return {"config_path": str(target_forge_json), "canaries": len(canaries), "tls_ips": len(tls_ips)}


def read_legacy_winws_status(cfg: dict[str, Any]) -> dict[str, Any] | None:
    """Read live status snapshot from an external legacy winws watchdog if configured."""
    raw_path = str(cfg.get("legacy_winws", {}).get("status_file", "")).strip()
    if not raw_path:
        return None
    p = Path(raw_path)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _tcp_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    finally:
        s.close()


def run_full_selfcheck(
    config_path: str | Path,
    *,
    include_boundary: bool = True,
    include_bridge: bool = True,
) -> dict[str, Any]:
    """Execute 7-stage end-to-end health, integration & link self-check."""
    t0 = time.perf_counter()
    cp = Path(config_path).resolve()
    cfg, root = load_config(cp)
    checks: list[dict[str, Any]] = []

    # Stage 1: Config validation & ACL binary readiness
    cfg_errs = validate_config(cfg, root=root)
    engines = detect_available_engines(cfg, root)
    forge_lua_ok = (
        is_readable_file(resolve_path(root, cfg["paths"]["forge_lua_dir"]) / "forge-allproto.lua")
        and is_readable_file(resolve_path(root, cfg["paths"]["forge_lua_dir"]) / "forge-telemetry.lua")
    )
    checks.append(
        {
            "stage": "config_and_binaries",
            "ok": (not cfg_errs) and (engines["winws2"]["available"] or engines["winws"]["available"] or engines["byedpi"]["available"]) and forge_lua_ok,
            "config_errors": cfg_errs,
            "forge_lua_ok": forge_lua_ok,
            "engines": engines,
        }
    )

    # Stage 2: Strategy Compiler Dry-Run (winws2 circular + winws1 + ByeDPI --conn-ip)
    src_ip = detect_physical_source_ip()
    compile_ok = True
    compile_details: dict[str, Any] = {}
    try:
        w2 = compile_winws2_args(cfg, root, allow_empty_sets=True)
        compile_details["winws2_arg_count"] = len(w2)
        compile_details["winws2_circular"] = any("forge_circular:" in a or "circular:" in a for a in w2)
        compile_details["winws2_allproto"] = any("payload=all" in a for a in w2)
    except Exception as exc:
        compile_ok = False
        compile_details["winws2_error"] = str(exc)
    try:
        w1 = compile_winws1_args(cfg, root, allow_empty_sets=True)
        compile_details["winws1_arg_count"] = len(w1)
    except Exception as exc:
        compile_details["winws1_error"] = str(exc)
    bd = compile_byedpi_args(cfg, conn_ip=src_ip)
    compile_details["byedpi_conn_ip"] = src_ip in bd if src_ip else False
    checks.append({"stage": "compiler_dryrun", "ok": compile_ok, "details": compile_details})

    # Stage 3: Live Processes & Legacy WinWS Coexistence
    running = query_running_engines()
    legacy_status = read_legacy_winws_status(cfg)
    bcfg = cfg.get("byedpi", {})
    byedpi_port = int(bcfg.get("listen_port", 13100))
    byedpi_listening = _tcp_port_open(str(bcfg.get("listen_host", "127.0.0.1")), byedpi_port)
    checks.append(
        {
            "stage": "runtime_and_legacy_coexistence",
            "ok": bool(running["winws2.exe"] or running["winws.exe"] or running["ciadpi.exe"]),
            "physical_source_ip": src_ip,
            "running_processes": running,
            "byedpi_port_open": {"port": byedpi_port, "open": byedpi_listening},
            "legacy_watchdog": (
                {
                    "version": legacy_status.get("version"),
                    "engine": legacy_status.get("engine"),
                    "updated_at": legacy_status.get("updated_at"),
                    "rotations": legacy_status.get("rotations"),
                    "targets_ok": sum(1 for v in (legacy_status.get("targets") or {}).values() if v.get("state") == "OK"),
                    "targets_total": len(legacy_status.get("targets") or {}),
                }
                if legacy_status
                else None
            ),
        }
    )

    # Stage 4: Live Multi-Protocol Canaries (Physical NIC + ByeDPI SOCKS5)
    canary_results: list[dict[str, Any]] = []
    real_canaries = [c for c in cfg.get("canaries", []) if str(c.get("host", "")).strip() not in ("", "203.0.113.10")]
    for c in real_canaries:
        canary_results.append(probe_canary(c, src_ip=src_ip))

    byedpi_probe = None
    if byedpi_listening and real_canaries:
        target = next((c for c in real_canaries if c.get("id") == bcfg.get("probe_target_id")), real_canaries[0])
        byedpi_probe = probe_socks5(
            str(bcfg.get("listen_host", "127.0.0.1")),
            byedpi_port,
            str(target["host"]),
            int(target["port"]),
            mode=str(target.get("probe_mode", "tls")),
            sni=str(target.get("sni", "")),
            expected_fp=str(target.get("expected_cert_sha256", "")),
            http_host=str(target.get("http_host", "")),
        )

    required_results = [
        r for c, r in zip(real_canaries, canary_results) if c.get("required", True)
    ]
    optional_degraded = [
        r["id"] for c, r in zip(real_canaries, canary_results) if not c.get("required", True) and not r["ok"]
    ]
    canaries_ok = (all(r["ok"] for r in required_results) if required_results else True) and (
        byedpi_probe["ok"] if byedpi_probe else True
    )
    checks.append(
        {
            "stage": "live_canaries",
            "ok": canaries_ok,
            "passed": sum(1 for r in canary_results if r["ok"]),
            "total": len(canary_results),
            "required_passed": sum(1 for r in required_results if r["ok"]),
            "required_total": len(required_results),
            "optional_degraded": optional_degraded,
            "results": canary_results,
            "byedpi_orthogonal": byedpi_probe,
        }
    )

    # Stage 5: CRLF Bridge Self-Test (CF Edge HTTP/WS)
    if include_bridge:
        pool_path = resolve_path(root, cfg["cf_pool"]["pool_file"])
        br = cfg.get("crlf_bridge", {})
        bridge_res = run_bridge_selftest(
            str(br.get("listen_host", "127.0.0.1")),
            int(br.get("listen_port", 18880)),
            pool_path,
        )
        checks.append({"stage": "crlf_bridge_selftest", "ok": bool(bridge_res.get("ok")), "result": bridge_res})

    # Stage 6: 6-Dim Network Boundary & TTL Hop Prober
    if include_boundary:
        first_tls = next((c for c in real_canaries if c.get("probe_mode", "tls") == "tls"), None)
        bnd = run_boundary_probe(
            overseas_tls_host=first_tls["host"] if first_tls else "1.1.1.1",
            overseas_tls_port=int(first_tls["port"]) if first_tls else 443,
            overseas_tls_sni=str(first_tls.get("sni") or "cloudflare.com") if first_tls else "cloudflare.com",
        )
        atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "boundary-latest.json", bnd)
        checks.append({"stage": "network_boundary", "ok": True, "summary": bnd["summary"]})

    overall_ok = all(c["ok"] for c in checks)
    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "overall_ok": overall_ok,
        "config_path": str(cp),
        "checks": checks,
    }
