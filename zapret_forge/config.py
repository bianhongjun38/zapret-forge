"""Configuration schema, validation, Target Sets, and atomic snapshot/rollback."""

from __future__ import annotations

import copy
import datetime
import json
import os
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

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
        "applist_file": "config/lists/applist.txt",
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


def resolve_path(root_dir: str | Path, raw_path: str) -> Path:
    """Resolve relative config paths cleanly against project root."""
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return (Path(root_dir) / p).resolve()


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


def validate_config(cfg: dict[str, Any]) -> list[str]:
    """Return list of validation errors (empty list == valid)."""
    errors: list[str] = []
    if cfg.get("engine") not in {"auto", "winws2", "winws", "byedpi"}:
        errors.append(f"Invalid engine: {cfg.get('engine')!r}")
    wf_prio = cfg.get("wf_priority", 1500)
    if not isinstance(wf_prio, int) or not (0 <= wf_prio <= 30000):
        errors.append("wf_priority must be an integer in [0, 30000]")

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

    return errors


def atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON atomically using temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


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
    errors = validate_config(cfg)
    if errors:
        raise ValueError("Invalid configuration: " + "; ".join(errors))
    cp = Path(config_path).resolve()
    root = project_root_from_config(cp)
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
    """Materialize process filter applist file if process filtering is enabled."""
    pf = cfg.get("process_filter", {})
    if not pf.get("enabled"):
        return None
    procs = [str(x).strip() for x in pf.get("processes", []) if str(x).strip()]
    if not procs:
        return None
    target = resolve_path(root, pf.get("applist_file", "config/lists/applist.txt"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(procs) + "\n", encoding="utf-8")
    return target
