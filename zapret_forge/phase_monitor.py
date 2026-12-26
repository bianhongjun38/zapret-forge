"""DPI STRICT/LOOSE Phase Monitor & Orthogonal ByeDPI Vector Verifier.

Evolved from winws-dpi-shield's dpi_phase_monitor.py with key upgrades:
1. Binds both direct baseline probes and spawned ciadpi.exe (`--conn-ip`) strictly to
   the physical NIC so Clash/Mihomo TUN never masks DPI interference.
2. Uses ephemeral localhost ports (zero port collision with active ByeDPI daemon).
3. Supports TLS (with optional cert pinning), plain HTTP, and non-TLS TCP modes.
"""

from __future__ import annotations

import datetime
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from .engines import is_readable_file
from .probes import detect_physical_source_ip, probe_canary, probe_socks5


def _ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_byedpi_vector(
    ciadpi_exe: Path,
    target: dict[str, Any],
    extra_args: list[str],
    src_ip: str | None,
) -> dict[str, Any]:
    if not is_readable_file(ciadpi_exe):
        return {"ok": False, "state": "MISSING_BIN", "error": f"ciadpi unreadable: {ciadpi_exe}"}

    port = _ephemeral_port()
    cmd = [str(ciadpi_exe), "--ip", "127.0.0.1", "--port", str(port)]
    if src_ip:
        cmd.extend(["--conn-ip", src_ip])
    cmd.extend(extra_args)

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        cmd,
        cwd=str(ciadpi_exe.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )
    try:
        time.sleep(0.35)
        if proc.poll() is not None:
            return {"ok": False, "state": "PROC_EXITED", "error": f"rc={proc.returncode}"}
        return probe_socks5(
            "127.0.0.1",
            port,
            str(target["host"]),
            int(target["port"]),
            mode=str(target.get("probe_mode", "tls")),
            sni=str(target.get("sni", "")),
            expected_fp=str(target.get("expected_cert_sha256", "")),
            http_host=str(target.get("http_host", "")),
            timeout=5.0,
        )
    finally:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def probe_dpi_phase(
    ciadpi_exe: Path,
    target: dict[str, Any],
    *,
    rounds: int = 1,
    interval_sec: int = 10,
) -> dict[str, Any]:
    """Compare direct physical-NIC handshake vs orthogonal ByeDPI splitSNI & tlsrec vectors."""
    src_ip = detect_physical_source_ip()
    mode = str(target.get("probe_mode", "tls"))
    vectors: list[tuple[str, list[str]]] = (
        [
            ("byedpi_splitSNI", ["-s", "1+s"]),
            ("byedpi_tlsrec", ["-r", "1+s"]),
            ("byedpi_oob", ["-o1", "-s1", "-An"]),
        ]
        if mode == "tls"
        else [
            ("byedpi_split2", ["-s2", "-An"]),
            ("byedpi_oob_all", ["-o1", "-s1", "-An"]),
        ]
    )

    history: list[dict[str, Any]] = []
    for idx in range(1, max(1, rounds) + 1):
        direct = probe_canary(target, src_ip=src_ip)
        vec_results = {
            vname: _run_byedpi_vector(ciadpi_exe, target, vargs, src_ip)
            for vname, vargs in vectors
        }
        any_vec_ok = any(r.get("ok") for r in vec_results.values())
        if direct["ok"]:
            phase = "LOOSE_OR_PROTECTED"
        elif any_vec_ok:
            phase = "STRICT_DPI_BYPASSABLE"
        elif direct.get("state") == "SYN_TIMEOUT":
            phase = "SYN_COOLDOWN_OR_IP_BLOCK"
        else:
            phase = "STRICT_OR_UNREACHABLE"

        history.append(
            {
                "round": idx,
                "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
                "phase": phase,
                "direct": direct,
                "vectors": vec_results,
            }
        )
        if idx < rounds:
            time.sleep(max(1, interval_sec))

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "physical_source_ip": src_ip,
        "target": target,
        "rounds": history,
        "latest_phase": history[-1]["phase"] if history else "UNKNOWN",
    }
