"""Crash-proof multi-engine supervisor (winws2 -> winws -> ByeDPI -> SpoofDPI).

Incorporates hard-won Windows stability guards:
- Real byte-readability check (open(..., 'rb').read(1)) to catch empty-DACL NTFS ACL traps
- Graceful OSError/PermissionError cascade instead of startup crash
- Live Lua FORGE_ROTATE telemetry parser from winws2 stderr
- Clean process inventory & resource inspection
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import resolve_path
from .probes import detect_physical_source_ip
from .strategies import (
    compile_byedpi_args,
    compile_spoofdpi_args,
    compile_winws1_args,
    compile_winws2_args,
)

FORGE_ROTATE_RE = re.compile(
    r"FORGE_ROTATE\s+host=(?P<host>\S+)\s+from=(?P<from_s>\d+)\s+to=(?P<to_s>\d+)(?:\s+total=(?P<total>\d+))?"
)


def is_readable_file(path: Path) -> bool:
    """Verify file both exists AND is readable under current Windows ACL token."""
    try:
        with path.open("rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def detect_available_engines(cfg: dict[str, Any], root: Path) -> dict[str, dict[str, Any]]:
    """Inspect all four supported DPI engines on disk."""
    p = cfg["paths"]
    w2_exe = resolve_path(root, p["winws2_exe"])
    w2_lua = resolve_path(root, p["winws2_lua_dir"])
    w1_exe = resolve_path(root, p["winws_exe"])
    bd_exe = resolve_path(root, p["ciadpi_exe"])
    sd_exe = resolve_path(root, p["spoofdpi_exe"])

    w2_lua_ok = (
        is_readable_file(w2_lua / "zapret-lib.lua")
        and is_readable_file(w2_lua / "zapret-antidpi.lua")
    )
    w2_auto_ok = is_readable_file(w2_lua / "zapret-auto.lua")
    w2_drv_ok = is_readable_file(w2_exe.parent / "WinDivert.dll") and is_readable_file(w2_exe.parent / "WinDivert64.sys")
    w2_ok = is_readable_file(w2_exe) and w2_lua_ok and w2_drv_ok

    w1_drv_ok = is_readable_file(w1_exe.parent / "WinDivert.dll") and is_readable_file(w1_exe.parent / "WinDivert64.sys")
    w1_ok = is_readable_file(w1_exe) and w1_drv_ok

    return {
        "winws2": {
            "available": w2_ok,
            "circular_ready": w2_ok and w2_auto_ok,
            "exe": str(w2_exe),
            "exe_readable": is_readable_file(w2_exe),
            "driver_readable": w2_drv_ok,
            "lua_readable": w2_lua_ok,
            "auto_lua_readable": w2_auto_ok,
        },
        "winws": {
            "available": w1_ok,
            "exe": str(w1_exe),
            "driver_readable": w1_drv_ok,
        },
        "byedpi": {
            "available": is_readable_file(bd_exe),
            "exe": str(bd_exe),
        },
        "spoofdpi": {
            "available": is_readable_file(sd_exe),
            "exe": str(sd_exe),
        },
    }


def resolve_primary_engine(cfg: dict[str, Any], root: Path) -> str:
    """Choose best available kernel/userspace engine respecting user preference."""
    avail = detect_available_engines(cfg, root)
    pref = str(cfg.get("engine", "auto")).lower()
    if pref == "winws2":
        if avail["winws2"]["available"]:
            return "winws2"
        if cfg.get("watchdog", {}).get("auto_fallback_to_winws", True) and avail["winws"]["available"]:
            return "winws"
        return "byedpi"
    if pref == "winws":
        return "winws" if avail["winws"]["available"] else "byedpi"
    if pref == "byedpi":
        return "byedpi"
    # auto priority: winws2 -> winws -> byedpi
    if avail["winws2"]["available"]:
        return "winws2"
    if avail["winws"]["available"]:
        return "winws"
    return "byedpi"


def stop_image(image_name: str) -> None:
    """Force-terminate Windows process by image name silently."""
    try:
        subprocess.run(
            ["taskkill", "/F", "/IM", image_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except OSError:
        pass


def query_running_engines() -> dict[str, list[dict[str, Any]]]:
    """Inspect live running DPI engine processes on Windows via tasklist CSV."""
    targets = ("winws2.exe", "winws.exe", "ciadpi.exe", "spoofdpi.exe")
    found: dict[str, list[dict[str, Any]]] = {t: [] for t in targets}
    try:
        res = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in res.stdout.splitlines():
            cols = [c.strip('"') for c in line.split('","')]
            if len(cols) >= 5:
                img = cols[0].lower()
                if img in found:
                    found[img].append({"pid": int(cols[1]) if cols[1].isdigit() else 0, "mem": cols[4]})
    except OSError:
        pass
    return found


class EngineSupervisor:
    """Lifecycle controller for kernel WinDivert engine + orthogonal user-space L7 engines."""

    def __init__(self, cfg: dict[str, Any], root: Path):
        self.cfg = cfg
        self.root = root
        self.log_dir = resolve_path(root, cfg["paths"]["log_dir"])
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.primary_proc: subprocess.Popen[bytes] | None = None
        self.primary_engine: str = ""
        self.byedpi_proc: subprocess.Popen[bytes] | None = None
        self.spoofdpi_proc: subprocess.Popen[bytes] | None = None
        self.stderr_path: Path = self.log_dir / "engine-stderr.log"
        self.last_args: list[str] = []
        self._stderr_offset: int = 0
        self.rotation_events: list[dict[str, Any]] = []

    def stop_primary(self) -> None:
        if self.primary_proc and self.primary_proc.poll() is None:
            try:
                self.primary_proc.terminate()
                self.primary_proc.wait(timeout=3)
            except Exception:
                try:
                    self.primary_proc.kill()
                except Exception:
                    pass
        self.primary_proc = None
        stop_image("winws2.exe")
        stop_image("winws.exe")

    def stop_all(self) -> None:
        self.stop_primary()
        for attr, img in (("byedpi_proc", "ciadpi.exe"), ("spoofdpi_proc", "spoofdpi.exe")):
            proc = getattr(self, attr)
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            setattr(self, attr, None)
            stop_image(img)

    def start_primary(
        self,
        *,
        override_strategy_id: str | None = None,
        ttl_override: int | None = None,
    ) -> tuple[str, bool, str]:
        """Start winws2 (with automatic crash-proof fallback to winws v1)."""
        self.stop_primary()
        engine = resolve_primary_engine(self.cfg, self.root)
        candidates = [engine]
        if engine == "winws2" and self.cfg.get("watchdog", {}).get("auto_fallback_to_winws", True):
            candidates.append("winws")

        last_err = ""
        for eng in candidates:
            if eng == "byedpi":
                self.primary_engine = "byedpi-only"
                return "byedpi-only", True, "Running in user-space ByeDPI-only mode"
            try:
                if eng == "winws2":
                    exe = resolve_path(self.root, self.cfg["paths"]["winws2_exe"])
                    args = compile_winws2_args(
                        self.cfg,
                        self.root,
                        override_strategy_id=override_strategy_id,
                        ttl_override=ttl_override,
                        require_auto_lua=True,
                    )
                else:
                    exe = resolve_path(self.root, self.cfg["paths"]["winws_exe"])
                    args = compile_winws1_args(
                        self.cfg,
                        self.root,
                        strategy_id=override_strategy_id,
                    )

                if not is_readable_file(exe):
                    raise PermissionError(f"Engine binary unreadable (ACL or missing): {exe}")

                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                with self.stderr_path.open("wb") as stderr_f:
                    self._stderr_offset = 0
                    proc = subprocess.Popen(
                        [str(exe), *args],
                        cwd=str(exe.parent),
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_f,
                        creationflags=creationflags,
                    )
                time.sleep(0.8)
                rc = proc.poll()
                if rc is not None:
                    tail = self.read_stderr_tail(300)
                    last_err = f"{eng} exited immediately rc={rc}: {tail}"
                    continue

                self.primary_proc = proc
                self.primary_engine = eng
                self.last_args = args
                return eng, True, f"Started {eng} pid={proc.pid}"
            except Exception as exc:
                last_err = f"{eng} launch error: {type(exc).__name__}: {exc}"
                continue

        self.primary_engine = "failed"
        return "failed", False, last_err

    def start_byedpi(self) -> tuple[bool, str]:
        """Start orthogonal L7 user-space ByeDPI SOCKS5 backup."""
        if not self.cfg.get("byedpi", {}).get("enabled", True):
            return False, "byedpi disabled"
        exe = resolve_path(self.root, self.cfg["paths"]["ciadpi_exe"])
        if not is_readable_file(exe):
            return False, f"ciadpi unreadable: {exe}"
        stop_image("ciadpi.exe")
        src_ip = detect_physical_source_ip()
        args = compile_byedpi_args(self.cfg, conn_ip=src_ip)
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self.byedpi_proc = subprocess.Popen(
                [str(exe), *args],
                cwd=str(exe.parent),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            time.sleep(0.35)
            if self.byedpi_proc.poll() is not None:
                return False, f"ciadpi exited rc={self.byedpi_proc.returncode}"
            return True, f"ciadpi pid={self.byedpi_proc.pid}"
        except OSError as exc:
            return False, f"ciadpi error: {exc}"

    def start_spoofdpi(self) -> tuple[bool, str]:
        """Start optional SpoofDPI user-space proxy."""
        if not self.cfg.get("spoofdpi", {}).get("enabled", False):
            return False, "spoofdpi disabled"
        exe = resolve_path(self.root, self.cfg["paths"]["spoofdpi_exe"])
        if not is_readable_file(exe):
            return False, f"spoofdpi unreadable: {exe}"
        stop_image("spoofdpi.exe")
        args = compile_spoofdpi_args(self.cfg)
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self.spoofdpi_proc = subprocess.Popen(
                [str(exe), *args],
                cwd=str(exe.parent),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            time.sleep(0.35)
            if self.spoofdpi_proc.poll() is not None:
                return False, f"spoofdpi exited rc={self.spoofdpi_proc.returncode}"
            return True, f"spoofdpi pid={self.spoofdpi_proc.pid}"
        except OSError as exc:
            return False, f"spoofdpi error: {exc}"

    def is_primary_alive(self) -> bool:
        if self.primary_engine == "byedpi-only":
            return self.byedpi_proc is not None and self.byedpi_proc.poll() is None
        return self.primary_proc is not None and self.primary_proc.poll() is None

    def read_stderr_tail(self, limit: int = 400) -> str:
        if not self.stderr_path.exists():
            return ""
        try:
            size = self.stderr_path.stat().st_size
            with self.stderr_path.open("rb") as f:
                if size > limit:
                    f.seek(size - limit)
                data = f.read(limit)
            return data.decode("utf-8", errors="replace").strip()
        except OSError:
            return ""

    def poll_kernel_rotations(self) -> list[dict[str, Any]]:
        """Read incremental FORGE_ROTATE telemetry lines emitted by lua/forge-telemetry.lua."""
        if not self.stderr_path.exists():
            return []
        new_events: list[dict[str, Any]] = []
        try:
            size = self.stderr_path.stat().st_size
            if size < self._stderr_offset:
                self._stderr_offset = 0
            # Bound single poll read to 64KB to prevent memory spikes during kernel log storms
            if size - self._stderr_offset > 65536:
                self._stderr_offset = size - 65536
            with self.stderr_path.open("rb") as f:
                f.seek(self._stderr_offset)
                chunk = f.read(65536)
                self._stderr_offset = f.tell()
            for line in chunk.decode("utf-8", errors="replace").splitlines():
                m = FORGE_ROTATE_RE.search(line)
                if m:
                    ev = {
                        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "host": m.group("host"),
                        "from": int(m.group("from_s")),
                        "to": int(m.group("to_s")),
                        "total": int(m.group("total") or 0),
                    }
                    new_events.append(ev)
                    self.rotation_events.append(ev)
            self.rotation_events = self.rotation_events[-50:]
        except OSError:
            pass
        return new_events
