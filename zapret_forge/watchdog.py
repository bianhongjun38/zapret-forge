"""Hybrid Dual-Loop Self-Healing Watchdog.

Fast loop (in-kernel, ms):
  `winws2.exe` + `lua/forge-telemetry.lua` (`forge_circular`) automatically rotates
  strategies per-host on incoming RST / retransmissions / HTTP hijack / UDP blackhole
  WITHOUT restarting `winws2.exe` or disrupting healthy connections.

Macro loop (Python supervisor, seconds):
  - Multi-protocol active canary probing (TLS + HTTP + Non-TLS Raw TCP + ByeDPI SOCKS5)
  - Automatic process crash recovery & engine cascade (winws2 -> winws -> ByeDPI)
  - Network environment change detection (campus WiFi <-> 5G hotspot <-> home fiber)
    with automatic 6-dim Boundary Re-Probe
  - Atomic live telemetry JSON (`state/telemetry.json`) consumed by CLI & Web Console
"""

from __future__ import annotations

import datetime
import signal
import time
from pathlib import Path
from typing import Any

from .boundary import run_boundary_probe
from .config import atomic_write_json, load_config, resolve_path
from .engines import EngineSupervisor, detect_available_engines
from .probes import detect_physical_source_ip, probe_canary, probe_socks5


class ForgeWatchdog:
    """Self-healing multi-engine guard daemon."""

    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path).resolve()
        self.cfg, self.root = load_config(self.config_path)
        self.state_dir = resolve_path(self.root, self.cfg["paths"]["state_dir"])
        self.log_dir = resolve_path(self.root, self.cfg["paths"]["log_dir"])
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.telemetry_path = self.state_dir / "telemetry.json"
        self.boundary_path = self.state_dir / "boundary-latest.json"
        self.log_file = self.log_dir / "watchdog.log"
        self.supervisor = EngineSupervisor(self.cfg, self.root)

        self._running = True
        self._fail_streak = 0
        self._macro_rotations = 0
        self._fallback_idx = 0
        self._last_rotate_ts = 0.0
        self._last_src_ip: str | None = None
        self._started_at = datetime.datetime.now().isoformat(timespec="seconds")

    def log(self, msg: str) -> None:
        line = f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
        print(line, flush=True)
        try:
            with self.log_file.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def stop(self) -> None:
        self._running = False
        self.supervisor.stop_all()

    def probe_all_canaries(self) -> dict[str, Any]:
        src_ip = detect_physical_source_ip()
        results: list[dict[str, Any]] = []
        for c in self.cfg.get("canaries", []):
            if str(c.get("host", "")).strip() in ("", "203.0.113.10"):
                continue
            results.append(probe_canary(c, src_ip=src_ip))

        byedpi_res: dict[str, Any] | None = None
        bcfg = self.cfg.get("byedpi", {})
        if bcfg.get("enabled", True):
            target_id = bcfg.get("probe_target_id", "")
            target = next((c for c in self.cfg.get("canaries", []) if c.get("id") == target_id), None)
            if not target and self.cfg.get("canaries"):
                target = self.cfg["canaries"][0]
            if target and str(target.get("host", "")).strip() not in ("", "203.0.113.10"):
                byedpi_res = probe_socks5(
                    str(bcfg.get("listen_host", "127.0.0.1")),
                    int(bcfg.get("listen_port", 1088)),
                    str(target["host"]),
                    int(target["port"]),
                    mode=str(target.get("probe_mode", "tls")),
                    sni=str(target.get("sni", "")),
                    expected_fp=str(target.get("expected_cert_sha256", "")),
                    http_host=str(target.get("http_host", "")),
                )

        required_ok = True
        for c, r in zip(
            [x for x in self.cfg.get("canaries", []) if str(x.get("host", "")).strip() not in ("", "203.0.113.10")],
            results,
        ):
            if c.get("required", True) and not r["ok"]:
                required_ok = False
        return {
            "physical_source_ip": src_ip,
            "required_ok": required_ok,
            "passed": sum(1 for r in results if r["ok"]),
            "total": len(results),
            "canaries": results,
            "byedpi": byedpi_res,
        }

    def _write_telemetry(self, probe_summary: dict[str, Any], state: str, note: str = "") -> None:
        payload = {
            "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "started_at": self._started_at,
            "state": state,
            "note": note,
            "primary_engine": self.supervisor.primary_engine,
            "primary_alive": self.supervisor.is_primary_alive(),
            "circular_enabled": bool(self.cfg.get("circular_enabled", True)),
            "active_strategy": self.cfg.get("active_strategy", ""),
            "macro_rotations": self._macro_rotations,
            "fail_streak": self._fail_streak,
            "physical_source_ip": probe_summary.get("physical_source_ip"),
            "probes": probe_summary,
            "kernel_rotations": self.supervisor.rotation_events[-20:],
            "engines_available": detect_available_engines(self.cfg, self.root),
            "stderr_tail": self.supervisor.read_stderr_tail(250),
        }
        atomic_write_json(self.telemetry_path, payload)

    def run_forever(self) -> None:
        """Main self-healing loop with outer exception recovery."""
        def _sig(_signum: int, _frame: Any) -> None:
            self.log("Shutdown signal received; stopping engines cleanly.")
            self.stop()

        signal.signal(signal.SIGINT, _sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _sig)

        self.log("zapret-forge watchdog starting...")
        b_ok, b_msg = self.supervisor.start_byedpi()
        self.log(f"Orthogonal ByeDPI: ok={b_ok} ({b_msg})")
        s_ok, s_msg = self.supervisor.start_spoofdpi()
        if self.cfg.get("spoofdpi", {}).get("enabled"):
            self.log(f"Orthogonal SpoofDPI: ok={s_ok} ({s_msg})")

        eng, ok, msg = self.supervisor.start_primary()
        self.log(f"Primary engine boot: engine={eng} ok={ok} ({msg})")

        wcfg = self.cfg.get("watchdog", {})
        interval = max(5, int(wcfg.get("check_interval_sec", 25)))
        fail_threshold = max(1, int(wcfg.get("fail_threshold", 2)))
        cooldown = max(10, int(wcfg.get("rotate_cooldown_sec", 30)))
        fallbacks: list[str] = list(self.cfg.get("fallback_strategies", []))

        while self._running:
            try:
                # 1. Reload config if changed on disk
                self.cfg, self.root = load_config(self.config_path)
                self.supervisor.cfg = self.cfg

                # 2. Poll in-kernel Lua circular rotation telemetry
                for ev in self.supervisor.poll_kernel_rotations():
                    self.log(
                        f"[KERNEL circular] host={ev['host']} rotated strategy {ev['from']} -> {ev['to']}/{ev['total']}"
                    )

                # 3. Detect physical network switch (e.g. Campus WiFi <-> 5G Hotspot)
                cur_ip = detect_physical_source_ip()
                if (
                    wcfg.get("network_reprobe_on_change", True)
                    and cur_ip
                    and self._last_src_ip
                    and cur_ip != self._last_src_ip
                ):
                    self.log(f"Network switch detected ({self._last_src_ip} -> {cur_ip}); running 6-dim boundary re-probe...")
                    rep = run_boundary_probe()
                    atomic_write_json(self.boundary_path, rep)
                    self.log(
                        f"Boundary re-probe: udp={rep['summary']['udp_class']} icmp={rep['summary']['icmp_class']} fake_ttl={rep['summary']['recommended_fake_ttl']}"
                    )
                self._last_src_ip = cur_ip

                # 4. Ensure primary engine & ByeDPI are alive
                if not self.supervisor.is_primary_alive():
                    self.log("Primary engine died unexpectedly; restarting...")
                    eng, ok, msg = self.supervisor.start_primary()
                    self.log(f"Restart result: engine={eng} ok={ok} ({msg})")
                if self.cfg.get("byedpi", {}).get("enabled", True):
                    if self.supervisor.byedpi_proc is None or self.supervisor.byedpi_proc.poll() is not None:
                        b_ok, b_msg = self.supervisor.start_byedpi()
                        self.log(f"ByeDPI revive: ok={b_ok} ({b_msg})")

                # 5. Active multi-protocol canary probes
                probe_res = self.probe_all_canaries()
                if probe_res["required_ok"]:
                    self._fail_streak = 0
                    self._write_telemetry(probe_res, "HEALTHY")
                else:
                    self._fail_streak += 1
                    self.log(
                        f"Canary degraded ({probe_res['passed']}/{probe_res['total']} OK, streak={self._fail_streak}/{fail_threshold})"
                    )
                    self._write_telemetry(probe_res, "DEGRADED", "Required canary failed")
                    now = time.monotonic()
                    if self._fail_streak >= fail_threshold and (now - self._last_rotate_ts) >= cooldown:
                        self._macro_rotations += 1
                        self._last_rotate_ts = now
                        self._fail_streak = 0
                        next_strat = fallbacks[self._fallback_idx % len(fallbacks)] if fallbacks else None
                        self._fallback_idx += 1
                        self.log(f"Macro self-heal rotation #{self._macro_rotations} -> strategy={next_strat}")
                        eng, ok, msg = self.supervisor.start_primary(override_strategy_id=next_strat)
                        self.log(f"Rotated primary: engine={eng} ok={ok} ({msg})")
                        self._write_telemetry(probe_res, "ROTATED", f"Rotated to {next_strat}")

            except Exception as exc:
                self.log(f"Watchdog loop recovered from unexpected exception: {type(exc).__name__}: {exc}")

            for _ in range(interval * 2):
                if not self._running:
                    break
                time.sleep(0.5)

        self.supervisor.stop_all()
        self.log("zapret-forge watchdog stopped.")
