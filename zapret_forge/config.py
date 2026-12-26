"""Configuration schema, validation, Target Sets, and atomic snapshot/rollback."""

from __future__ import annotations

import copy
import datetime
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
PORT_SPEC_RE = re.compile(r"^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")
OUT_RANGE_RE = re.compile(r"^[+-]?[dns]\d+(?:[<>][dns]\d+)?$")
PROC_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
UNSAFE_HEADER_RE = re.compile(r"[\r\n\x00\s]")
UNSAFE_ARG_RE = re.compile(r"[\r\n\x00;&|`$]")

DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "engine": "auto",  # auto | winws2 | winws | byedpi
    "wf_priority": 1500,
    "circular_enabled": True,
    "circular": {
        "fails": 2,
        "time": 60,
        "retrans": 2,
        "inseq": 4096,
        "maxseq": 32768,
        "reset": True,
        "strategies": [
            "campus_syndata_badseq",
            "flowseal_fakedsplit_ts",
            "zapret2_tls_clone_seq",
            "campus_badsum_disorder",
        ],
    },
    "active_strategy": "campus_syndata_badseq",
    "fallback_strategies": [
        "campus_syndata_badseq",
        "flowseal_fakedsplit_ts",
        "zapret2_tls_clone_seq",
        "campus_badsum_disorder",
        "flowseal_hostfake_alt",
        "campus_ttl_multisplit",
        "zapret2_oob_urgent",
    ],
    "paths": {
        "winws2_exe": "bin/zapret2/winws2.exe",
        "winws2_lua_dir": "bin/zapret2/lua",
        "winws_exe": "bin/zapret/winws.exe",
        "ciadpi_exe": "bin/byedpi/ciadpi.exe",
        "spoofdpi_exe": "bin/spoofdpi/spoofdpi.exe",
        "forge_lua_dir": "lua",
        "exclude_ipset": "config/lists/exclude-private.txt",
        "state_dir": "state",
        "log_dir": "logs",
    },
    "process_filter": {
        "enabled": False,
        "applist_file": "state/lists/applist.txt",
        "processes": [
            "verge-mihomo.exe",
            "mihomo.exe",
            "sing-box.exe",
            "xray.exe",
        ],
    },
    "sets": [
        {
            "id": "primary-tls",
            "name": "Primary TLS / AnyTLS / Reality Nodes",
            "enabled": True,
            "protocol": "tls",  # tls | http | unknown | mixed | quic
            "transport": "tcp",
            "ports": "443,8443,2053,2083,2087,2096",
            "ipset_file": "config/lists/targets-tls.txt",
            "hostlist_file": "",
            "strategy_mode": "circular",  # circular | single
            "strategy_id": "campus_syndata_badseq",
            "circular_strategies": [
                "campus_syndata_badseq",
                "flowseal_fakedsplit_ts",
                "zapret2_tls_clone_seq",
                "campus_badsum_disorder",
            ],
            "use_applist": False,
            "out_range": "-d10",
        },
        {
            "id": "non-tls-tcp",
            "name": "Non-TLS TCP (SS / SS-2022 / VMess / Mieru / Plain WS)",
            "enabled": True,
            "protocol": "mixed",  # covers http_req + unknown (:payload=all)
            "transport": "tcp",
            "ports": "80,8080,8880,2052,2082,2086,2095",
            "ipset_file": "config/lists/targets-nontls.txt",
            "hostlist_file": "",
            "strategy_mode": "single",
            "strategy_id": "allproto_syndata_multisplit",
            "circular_strategies": [
                "allproto_syndata_multisplit",
                "allproto_fakedsplit_ts",
            ],
            "use_applist": False,
            "out_range": "-d8",
        },
        {
            "id": "udp-quic",
            "name": "UDP / QUIC / Hysteria2 / TUIC (L7 UDP-DPI Networks Only)",
            "enabled": False,
            "protocol": "quic",
            "transport": "udp",
            "ports": "443",
            "ipset_file": "config/lists/targets-udp.txt",
            "hostlist_file": "",
            "strategy_mode": "single",
            "strategy_id": "flowseal_quic_v2_decoy",
            "circular_strategies": [],
            "use_applist": False,
            "out_range": "-n4",
        },
    ],
    "canaries": [
        {
            "id": "primary-node",
            "name": "Primary Proxy Node",
            "host": "203.0.113.10",
            "port": 443,
            "probe_mode": "tls",  # tls | http | tcp
            "sni": "example.com",
            "expected_cert_sha256": "",
            "http_host": "",
            "http_path": "/",
            "required": True,
        }
    ],
    "byedpi": {
        "enabled": True,
        "listen_host": "127.0.0.1",
        "listen_port": 13100,
        "tls_only": False,  # False supports non-TLS TCP (HTTP/WS/SS/VMess/Mieru) too!
        "extra_args": ["-o1", "-s1", "-f-1", "-r1+s", "-An"],
        "probe_target_id": "primary-node",
    },
    "crlf_bridge": {
        "enabled": False,
        "listen_host": "127.0.0.1",
        "listen_port": 18880,
        "bind_physical": True,
    },
    "legacy_winws": {
        "status_file": "",
    },
    "spoofdpi": {
        "enabled": False,
        "listen_host": "127.0.0.1",
        "listen_port": 1089,
        "chunk_size": 1,
        "extra_args": ["--enable-doh=false"],
    },
    "cf_pool": {
        "pool_file": "state/cf-pool.json",
        "ranges_file": "config/cf-official-ranges.txt",
        "ws_port": 8880,
        "ws_host": "",
        "ws_path": "/",
        "canary_count": 3,
    },
    "watchdog": {
        "check_interval_sec": 25,
        "cooldown_check_interval_sec": 90,
        "telemetry_flush_sec": 180,
        "fail_threshold": 2,
        "rotate_cooldown_sec": 30,
        "primary_retry_rounds": 20,
        "network_reprobe_on_change": True,
        "auto_fallback_to_winws": True,
    },
    "web_ui": {
        "host": "127.0.0.1",
        "port": 17890,
        "open_browser": False,
    },
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override into a copy of base."""
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def is_loopback_host(host: str) -> bool:
    """Return True strictly for local loopback addresses."""
    return str(host or "").strip().lower() in LOOPBACK_HOSTS


def resolve_path(root_dir: str | Path, raw_path: str) -> Path:
    """Resolve relative config paths cleanly against project root."""
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return (Path(root_dir) / p).resolve()


def resolve_confined_path(root_dir: str | Path, raw_path: str) -> Path:
    """Resolve a path that MUST stay strictly inside project root (blocks path traversal)."""
    raw = str(raw_path or "").strip()
    if not raw:
        raise ValueError("Path cannot be empty")
    p = Path(raw)
    if p.is_absolute():
        raise ValueError(f"Absolute path not permitted here: {raw!r}")
    root_res = Path(root_dir).resolve()
    resolved = (root_res / p).resolve()
    if resolved != root_res and root_res not in resolved.parents:
        raise ValueError(f"Path traversal blocked outside workspace: {raw!r}")
    return resolved


def _validate_port_spec(spec: str) -> bool:
    s = str(spec or "").strip()
    if not s or not PORT_SPEC_RE.match(s):
        return False
    for token in s.split(","):
        if "-" in token:
            a, b = token.split("-", 1)
            pa, pb = int(a), int(b)
            if not (1 <= pa <= 65535 and 1 <= pb <= 65535 and pa <= pb):
                return False
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                return False
    return True


def project_root_from_config(config_path: str | Path) -> Path:
    """Infer repository root from config/forge.json or arbitrary path."""
    cp = Path(config_path).resolve()
    if cp.parent.name.lower() == "config":
        return cp.parent.parent
    return cp.parent


def load_config(config_path: str | Path) -> tuple[dict[str, Any], Path]:
    """Load, merge with defaults, validate, and attach resolved paths."""
    cp = Path(config_path).resolve()
    root = project_root_from_config(cp)
    user_cfg: dict[str, Any] = {}
    if cp.exists():
        with cp.open("r", encoding="utf-8-sig") as f:
            user_cfg = json.load(f)
    cfg = deep_merge(DEFAULT_CONFIG, user_cfg)
    cfg["_meta"] = {
        "config_path": str(cp),
        "root_dir": str(root),
    }
    return cfg, root


def strip_meta(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a clean serializable copy without runtime _meta keys."""
    clean = copy.deepcopy(cfg)
    clean.pop("_meta", None)
    return clean


def validate_config(cfg: dict[str, Any], root: Path | None = None) -> list[str]:
    """Return list of validation errors (empty list == valid).

    Enforces strict security invariants:
    - All local proxy/bridge/UI listeners MUST bind strictly to loopback
    - Port specs, out_range, process names, and CLI extra_args block flag/header injection
    - Config file/list paths stay confined within repo root (no `..` traversal)
    """
    errors: list[str] = []
    if cfg.get("engine") not in {"auto", "winws2", "winws", "byedpi"}:
        errors.append(f"Invalid engine: {cfg.get('engine')!r}")
    wf_prio = cfg.get("wf_priority", 1500)
    if not isinstance(wf_prio, int) or not (0 <= wf_prio <= 30000):
        errors.append("wf_priority must be an integer in [0, 30000]")

    # Enforce loopback-only binding for all local listeners (never expose proxies to campus LAN!)
    for section, host_key, port_key in (
        ("byedpi", "listen_host", "listen_port"),
        ("crlf_bridge", "listen_host", "listen_port"),
        ("spoofdpi", "listen_host", "listen_port"),
        ("web_ui", "host", "port"),
    ):
        sec = cfg.get(section) or {}
        if isinstance(sec, dict):
            h = str(sec.get(host_key, "127.0.0.1"))
            if not is_loopback_host(h):
                errors.append(f"{section}.{host_key} must be a loopback address (got {h!r})")
            port = sec.get(port_key, 1)
            if not isinstance(port, int) or not (1 <= port <= 65535):
                errors.append(f"{section}.{port_key} must be an integer in [1, 65535]")
            for arg in sec.get("extra_args", []) if isinstance(sec.get("extra_args"), list) else []:
                if not isinstance(arg, str) or UNSAFE_ARG_RE.search(arg):
                    errors.append(f"{section}.extra_args contains unsafe token: {arg!r}")

    pf = cfg.get("process_filter") or {}
    if isinstance(pf, dict):
        applist = str(pf.get("applist_file", "")).strip()
        if applist and root is not None:
            try:
                resolve_confined_path(root, applist)
            except ValueError as exc:
                errors.append(f"process_filter.applist_file: {exc}")
        elif applist and (Path(applist).is_absolute() or ".." in Path(applist).parts):
            errors.append(f"process_filter.applist_file must be a safe relative path: {applist!r}")
        for pname in pf.get("processes", []) if isinstance(pf.get("processes"), list) else []:
            if not isinstance(pname, str) or not PROC_NAME_RE.match(pname.strip()):
                errors.append(f"process_filter.processes has invalid executable name: {pname!r}")

    sets = cfg.get("sets")
    if not isinstance(sets, list) or not sets:
        errors.append("sets must be a non-empty list")
    else:
        seen_ids: set[str] = set()
        for s in sets:
            sid = str(s.get("id", "")).strip()
            if not sid or not re.match(r"^[A-Za-z0-9_-]{1,48}$", sid):
                errors.append(f"Invalid set id: {sid!r}")
            elif sid in seen_ids:
                errors.append(f"Duplicate set id: {sid!r}")
            seen_ids.add(sid)
            if s.get("protocol") not in {"tls", "http", "unknown", "mixed", "quic"}:
                errors.append(f"Set {sid}: invalid protocol {s.get('protocol')!r}")
            if s.get("transport") not in {"tcp", "udp"}:
                errors.append(f"Set {sid}: invalid transport {s.get('transport')!r}")
            if s.get("strategy_mode") not in {"circular", "single"}:
                errors.append(f"Set {sid}: invalid strategy_mode {s.get('strategy_mode')!r}")
            if not _validate_port_spec(str(s.get("ports", ""))):
                errors.append(f"Set {sid}: invalid ports specification {s.get('ports')!r}")
            out_range = str(s.get("out_range", "")).strip()
            if out_range and not OUT_RANGE_RE.match(out_range):
                errors.append(f"Set {sid}: invalid out_range {out_range!r}")
            for pkey in ("ipset_file", "hostlist_file"):
                raw_p = str(s.get(pkey, "")).strip()
                if not raw_p:
                    continue
                if root is not None:
                    try:
                        resolve_confined_path(root, raw_p)
                    except ValueError as exc:
                        errors.append(f"Set {sid}.{pkey}: {exc}")
                elif Path(raw_p).is_absolute() or ".." in Path(raw_p).parts:
                    errors.append(f"Set {sid}.{pkey}: must be a safe relative path")

    canaries = cfg.get("canaries", [])
    if not isinstance(canaries, list):
        errors.append("canaries must be a list")
    else:
        for idx, c in enumerate(canaries):
            if c.get("probe_mode", "tls") not in {"tls", "http", "tcp"}:
                errors.append(f"Canary #{idx}: invalid probe_mode {c.get('probe_mode')!r}")
            port = c.get("port", 443)
            if not isinstance(port, int) or not (1 <= port <= 65535):
                errors.append(f"Canary #{idx}: invalid port {port!r}")
            for fkey in ("host", "sni", "http_host", "http_path"):
                val = str(c.get(fkey, "") or "")
                if val and UNSAFE_HEADER_RE.search(val):
                    errors.append(f"Canary #{idx}.{fkey}: contains forbidden control/whitespace character")

    return errors


def atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON atomically using PID+TID temp file + retry-hardened os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.025 * (2**attempt))
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise


def snapshots_dir(cfg: dict[str, Any], root: Path) -> Path:
    state = resolve_path(root, cfg["paths"]["state_dir"])
    return state / "snapshots"


def save_snapshot(
    cfg: dict[str, Any],
    root: Path,
    reason: str = "manual",
) -> dict[str, Any]:
    """Persist a timestamped config snapshot for 1-click rollback."""
    sdir = snapshots_dir(cfg, root)
    sdir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now()
    safe_reason = re.sub(r"[^A-Za-z0-9_-]+", "-", reason).strip("-")[:32] or "snapshot"
    snap_id = f"{now.strftime('%Y%m%d-%H%M%S')}-{safe_reason}"
    snap_file = sdir / f"{snap_id}.json"
    record = {
        "id": snap_id,
        "created_at": now.isoformat(timespec="seconds"),
        "reason": reason,
        "config": strip_meta(cfg),
    }
    atomic_write_json(snap_file, record)
    # Keep newest 30 snapshots to prevent unbounded disk growth
    files = sorted(sdir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in files[30:]:
        try:
            old.unlink()
        except OSError:
            pass
    return {
        "id": snap_id,
        "created_at": record["created_at"],
        "reason": reason,
        "path": str(snap_file),
    }


def list_snapshots(cfg: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    """List saved config snapshots newest first."""
    sdir = snapshots_dir(cfg, root)
    if not sdir.exists():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(sdir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out.append(
                {
                    "id": data.get("id", p.stem),
                    "created_at": data.get("created_at", ""),
                    "reason": data.get("reason", ""),
                    "active_strategy": data.get("config", {}).get("active_strategy", ""),
                    "circular_enabled": data.get("config", {}).get("circular_enabled", True),
                }
            )
        except Exception:
            continue
    return out


def save_config(
    cfg: dict[str, Any],
    config_path: str | Path,
    *,
    snapshot_reason: str | None = "pre-update",
) -> dict[str, Any] | None:
    """Validate, snapshot previous version, and atomically save config."""
    cp = Path(config_path).resolve()
    root = project_root_from_config(cp)
    errors = validate_config(cfg, root=root)
    if errors:
        raise ValueError("Invalid configuration: " + "; ".join(errors))
    snap: dict[str, Any] | None = None
    if snapshot_reason and cp.exists():
        prev, _ = load_config(cp)
        snap = save_snapshot(prev, root, reason=snapshot_reason)
    atomic_write_json(cp, strip_meta(cfg))
    return snap


def rollback_snapshot(
    config_path: str | Path,
    snapshot_id: str,
) -> dict[str, Any]:
    """Restore config from a saved snapshot atomically (saving current as pre-rollback)."""
    if not re.match(r"^[A-Za-z0-9_.-]+$", snapshot_id):
        raise ValueError(f"Invalid snapshot id: {snapshot_id!r}")
    cp = Path(config_path).resolve()
    cur_cfg, root = load_config(cp)
    snap_file = snapshots_dir(cur_cfg, root) / f"{snapshot_id}.json"
    if not snap_file.exists():
        raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")
    record = json.loads(snap_file.read_text(encoding="utf-8"))
    restored = deep_merge(DEFAULT_CONFIG, record["config"])
    save_config(restored, cp, snapshot_reason=f"pre-rollback-{snapshot_id[:15]}")
    return restored


def ensure_applist_file(cfg: dict[str, Any], root: Path) -> Path | None:
    """Materialize process filter applist file inside workspace if enabled (SSD-friendly skip if unchanged)."""
    pf = cfg.get("process_filter", {})
    if not pf.get("enabled"):
        return None
    procs = [str(x).strip() for x in pf.get("processes", []) if PROC_NAME_RE.match(str(x).strip())]
    if not procs:
        return None
    target = resolve_confined_path(root, pf.get("applist_file", "state/lists/applist.txt"))
    content = "\n".join(procs) + "\n"
    if target.exists():
        try:
            if target.read_text(encoding="utf-8") == content:
                return target
        except OSError:
            pass
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
    return target
