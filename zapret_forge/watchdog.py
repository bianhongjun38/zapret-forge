"""Hybrid Dual-Loop Self-Healing Watchdog (with Anti-Poisoning State Machine).

Fast loop (in-kernel, ms):
  `winws2.exe` + `lua/forge-telemetry.lua` (`forge_circular`) automatically rotates
  strategies per-host on incoming RST / retransmissions / HTTP hijack / UDP blackhole
  WITHOUT restarting `winws2.exe` or disrupting healthy connections.

Macro loop (Python supervisor, seconds):
  - Anti-poisoning failure classification (fused from winws-dpi-shield):
    separates `SYN_TIMEOUT` (IP cooldown / Wi-Fi blip -> NEVER rotates DPI strategy,
    switches to cooldown check cadence) from `DPI_FAIL` / `CERT_MISMATCH` (L7 DPI
    interference -> triggers controlled strategy rotation).
  - Live config hot-reload: automatically detects changes made in Web Console / CLI
    (via compiled argument fingerprint) and seamlessly reloads `winws2`.
  - Auto-return to primary strategy after `primary_retry_rounds` on fallback.
  - Bounded log rotation (2 MB) + optional co-supervision of RFC 7230 `crlf_bridge`.
  - Network environment change detection with automatic 6-dim Boundary Re-Probe.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import os
import signal
import threading
import time
from pathlib import Path
from typing import Any

from .boundary import run_boundary_probe
from .config import atomic_write_json, load_config, resolve_path
from .crlf_bridge import run_bridge_server
from .engines import EngineSupervisor, detect_available_engines
from .privacy import redact_secrets_text
from .probes import detect_physical_source_ip, probe_canary, probe_socks5
from .strategies import compile_winws2_args

MAX_LOG_BYTES = 2 * 1024 * 1024  # 2 MB bounded log rotation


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
        self._dpi_fail_streak = 0
        self._syn_cooldown = False
        self._macro_rotations = 0
        self._fallback_idx = 0
        self._on_fallback_rounds = 0
        self._active_override: str | None = None
        self._last_rotate_ts = 0.0
        self._last_src_ip: str | None = None
        self._compiled_sig: str = ""
        self._config_mtime_ns: int = self._stat_config_mtime()
        self._last_telemetry_sig: str = ""
        self._last_telemetry_write_ts: float = 0.0
        self._primary_crash_streak: int = 0
        self._next_restart_allowed_ts: float = 0.0
        self._bridge_thread: threading.Thread | None = None
        self._started_at = datetime.datetime.now().isoformat(timespec="seconds")

    def _stat_config_mtime(self) -> int:
        try:
            return self.config_path.stat().st_mtime_ns
        except OSError:
            return 0

    def log(self, msg: str) -> None:
        safe_msg = redact_secrets_text(msg)
        line = f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {safe_msg}"
        print(line, flush=True)
        try:
            if self.log_file.exists() and self.log_file.stat().st_size > MAX_LOG_BYTES:
                backup = self.log_file.with_suffix(".log.1")
                try:
                    os.replace(self.log_file, backup)
                except OSError:
                    pass
            with self.log_file.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def stop(self) -> None:
        self._running = False
        self.supervisor.stop_all()

    def _compute_config_sig(self) -> str:
        """Hash compiled winws2 args so Web UI / CLI edits trigger seamless hot-reload."""
        try:
            args = compile_winws2_args(
                self.cfg,
                self.root,
                override_strategy_id=self._active_override,
                allow_empty_sets=True,
                require_auto_lua=True,
            )
            return hashlib.sha256("\0".join(args).encode("utf-8")).hexdigest()[:16]
        except Exception:
            return ""

    def _maybe_start_crlf_bridge(self) -> None:
        br = self.cfg.get("crlf_bridge", {})
        if not br.get("enabled", False):
            return
        if self._bridge_thread and self._bridge_thread.is_alive():
            return
        pool_path = resolve_path(self.root, self.cfg["cf_pool"]["pool_file"])
        host = str(br.get("listen_host", "127.0.0.1"))
        port = int(br.get("listen_port", 18880))
        bind_phys = bool(br.get("bind_physical", True))

        def _runner() -> None:
            try:
                asyncio.run(run_bridge_server(host, port, pool_path, bind_physical=bind_phys))
            except Exception as exc:
                self.log(f"CRLF bridge stopped: {exc}")

        self._bridge_thread = threading.Thread(target=_runner, daemon=True)
        self._bridge_thread.start()
        self.log(f"CRLF bridge started in-process on {host}:{port}")

    def probe_all_canaries(self) -> dict[str, Any]:
        src_ip = detect_physical_source_ip()
        active_canaries = [
            c for c in self.cfg.get("canaries", []) if str(c.get("host", "")).strip() not in ("", "203.0.113.10")
        ]
        results = [probe_canary(c, src_ip=src_ip) for c in active_canaries]

        byedpi_res: dict[str, Any] | None = None
        bcfg = self.cfg.get("byedpi", {})
        if bcfg.get("enabled", True) and active_canaries:
            target_id = bcfg.get("probe_target_id", "")
            target = next((c for c in active_canaries if c.get("id") == target_id), active_canaries[0])
            byedpi_res = probe_socks5(
                str(bcfg.get("listen_host", "127.0.0.1")),
                int(bcfg.get("listen_port", 13100)),
                str(target["host"]),
                int(target["port"]),
                mode=str(target.get("probe_mode", "tls")),
                sni=str(target.get("sni", "")),
                expected_fp=str(target.get("expected_cert_sha256", "")),
                http_host=str(target.get("http_host", "")),
            )

        required_ok = True
        required_dpi_fail = False
        required_syn_timeout = False
        for c, r in zip(active_canaries, results):
            if not c.get("required", True):
                continue
            if not r["ok"]:
                required_ok = False
                st = r.get("state", "DPI_FAIL")
                if st == "SYN_TIMEOUT":
                    required_syn_timeout = True
                else:
                    required_dpi_fail = True

        return {
            "physical_source_ip": src_ip,
            "required_ok": required_ok,
            "required_dpi_fail": required_dpi_fail,
            "required_syn_timeout": required_syn_timeout and not required_dpi_fail,
            "passed": sum(1 for r in results if r["ok"]),
            "total": len(results),
            "canaries": results,
            "byedpi": byedpi_res,
        }

    def _write_telemetry(self, probe_summary: dict[str, Any], state: str, note: str = "", *, force: bool = False) -> None:
        # SSD wear guard: skip redundant full JSON rewrites when state is unchanged & HEALTHY
        canary_sig = tuple((c.get("id"), bool(c.get("ok")), c.get("state")) for c in probe_summary.get("canaries", []))
        state_sig = repr(
            (
                state,
                note,
                self.supervisor.primary_engine,
                self.supervisor.is_primary_alive(),
                self._active_override or self.cfg.get("active_strategy", ""),
                self._macro_rotations,
                self._dpi_fail_streak,
                self._syn_cooldown,
                probe_summary.get("physical_source_ip"),
                canary_sig,
                len(self.supervisor.rotation_events),
            )
        )
        flush_sec = max(30, int(self.cfg.get("watchdog", {}).get("telemetry_flush_sec", 180)))
        now = time.monotonic()
        if not force and state == "HEALTHY" and state_sig == self._last_telemetry_sig and (now - self._last_telemetry_write_ts) < flush_sec:
            return

        payload = {
            "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "started_at": self._started_at,
            "state": state,
            "note": note,
            "primary_engine": self.supervisor.primary_engine,
            "primary_alive": self.supervisor.is_primary_alive(),
            "circular_enabled": bool(self.cfg.get("circular_enabled", True)),
            "active_strategy": self._active_override or self.cfg.get("active_strategy", ""),
            "macro_rotations": self._macro_rotations,
            "dpi_fail_streak": self._dpi_fail_streak,
            "syn_cooldown": self._syn_cooldown,
            "physical_source_ip": probe_summary.get("physical_source_ip"),
            "probes": probe_summary,
            "kernel_rotations": self.supervisor.rotation_events[-20:],
            "engines_available": detect_available_engines(self.cfg, self.root),
            "stderr_tail": redact_secrets_text(self.supervisor.read_stderr_tail(250)),
        }
        atomic_write_json(self.telemetry_path, payload)
        self._last_telemetry_sig = state_sig
        self._last_telemetry_write_ts = now

    def run_forever(self) -> None:
        """Main self-healing loop with anti-poisoning state machine & config hot-reload."""
        def _sig(_signum: int, _frame: Any) -> None:
            self.log("Shutdown signal received; stopping engines cleanly.")
            self.stop()

        signal.signal(signal.SIGINT, _sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _sig)

        self.log("zapret-forge watchdog starting...")
        b_ok, b_msg = self.supervisor.start_byedpi()
        self.log(f"Orthogonal ByeDPI: ok={b_ok} ({b_msg})")
        if self.cfg.get("spoofdpi", {}).get("enabled"):
            s_ok, s_msg = self.supervisor.start_spoofdpi()
            self.log(f"Orthogonal SpoofDPI: ok={s_ok} ({s_msg})")
        self._maybe_start_crlf_bridge()

        eng, ok, msg = self.supervisor.start_primary()
        self._compiled_sig = self._compute_config_sig()
        self.log(f"Primary engine boot: engine={eng} ok={ok} ({msg})")

        while self._running:
            wcfg = self.cfg.get("watchdog", {})
            interval = max(5, int(wcfg.get("check_interval_sec", 25)))
            cooldown_interval = max(interval, int(wcfg.get("cooldown_check_interval_sec", 90)))
            fail_threshold = max(1, int(wcfg.get("fail_threshold", 2)))
            rotate_cooldown = max(10, int(wcfg.get("rotate_cooldown_sec", 30)))
            retry_rounds = max(5, int(wcfg.get("primary_retry_rounds", 20)))
            fallbacks: list[str] = list(self.cfg.get("fallback_strategies", []))

            try:
                # 1. Mtime-guarded hot-reload (zero disk reads when unchanged; preserves last-known-good on transient parse error)
                cur_mtime = self._stat_config_mtime()
                if cur_mtime and cur_mtime != self._config_mtime_ns:
                    try:
                        reloaded_cfg, reloaded_root = load_config(self.config_path)
                        self.cfg, self.root = reloaded_cfg, reloaded_root
                        self.supervisor.cfg = self.cfg
                        self._config_mtime_ns = cur_mtime
                        new_sig = self._compute_config_sig()
                        if new_sig and self._compiled_sig and new_sig != self._compiled_sig:
                            self.log("Config change detected on disk; hot-reloading primary engine...")
                            self._active_override = None
                            eng, ok, msg = self.supervisor.start_primary()
                            self._compiled_sig = self._compute_config_sig()
                            self.log(f"Hot-reload result: engine={eng} ok={ok} ({msg})")
                    except Exception as reload_exc:
                        self.log(f"Ignored transient config reload error (keeping last-known-good): {reload_exc}")

                self._maybe_start_crlf_bridge()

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
                    self.log("Physical network interface IP changed; running 6-dim boundary re-probe...")
                    rep = run_boundary_probe()
                    atomic_write_json(self.boundary_path, rep)
                    self.log(
                        f"Boundary re-probe: udp={rep['summary']['udp_class']} icmp={rep['summary']['icmp_class']} fake_ttl={rep['summary']['recommended_fake_ttl']}"
                    )
                self._last_src_ip = cur_ip

                # 4. Ensure primary engine & ByeDPI are alive (with crash-loop exponential backoff)
                if not self.supervisor.is_primary_alive():
                    now_mono = time.monotonic()
                    if now_mono >= self._next_restart_allowed_ts:
                        self._primary_crash_streak += 1
                        backoff = min(120, 5 * (2 ** min(4, self._primary_crash_streak - 1)))
                        self._next_restart_allowed_ts = now_mono + backoff
                        self.log(f"Primary engine died unexpectedly (streak={self._primary_crash_streak}); restarting (next backoff={backoff}s)...")
                        eng, ok, msg = self.supervisor.start_primary(override_strategy_id=self._active_override)
                        self.log(f"Restart result: engine={eng} ok={ok} ({msg})")
                        if ok:
                            self._primary_crash_streak = 0
                            self._next_restart_allowed_ts = 0.0
                else:
                    self._primary_crash_streak = 0
                    self._next_restart_allowed_ts = 0.0
                if self.cfg.get("byedpi", {}).get("enabled", True):
                    if self.supervisor.byedpi_proc is None or self.supervisor.byedpi_proc.poll() is not None:
                        b_ok, b_msg = self.supervisor.start_byedpi()
                        self.log(f"ByeDPI revive: ok={b_ok} ({b_msg})")

                # 5. Active multi-protocol canary probes + Anti-Poisoning state machine
                probe_res = self.probe_all_canaries()
                if probe_res["required_ok"]:
                    self._dpi_fail_streak = 0
                    self._syn_cooldown = False
                    if self._active_override is not None:
                        self._on_fallback_rounds += 1
                        if self._on_fallback_rounds >= retry_rounds:
                            self.log(f"Stable for {retry_rounds} rounds on fallback; restoring primary circular profile...")
                            self._active_override = None
                            self._on_fallback_rounds = 0
                            eng, ok, msg = self.supervisor.start_primary()
                            self._compiled_sig = self._compute_config_sig()
                            self.log(f"Restored primary: engine={eng} ok={ok} ({msg})")
                    self._write_telemetry(probe_res, "HEALTHY")
                elif probe_res["required_syn_timeout"]:
                    # Anti-poisoning: TCP SYN timeout is IP cooldown / network drop — DO NOT rotate DPI strategy!
                    self._syn_cooldown = True
                    self._dpi_fail_streak = 0
                    self.log("SYN_TIMEOUT cooldown detected (TCP connect blocked/offline); holding current strategy to avoid self-poisoning.")
                    self._write_telemetry(probe_res, "SYN_COOLDOWN", "Holding strategy during SYN timeout")
                else:
                    # Confirmed L7 DPI interference or cert mismatch -> controlled rotation
                    self._syn_cooldown = False
                    self._dpi_fail_streak += 1
                    self.log(
                        f"L7 DPI_FAIL detected ({probe_res['passed']}/{probe_res['total']} OK, streak={self._dpi_fail_streak}/{fail_threshold})"
                    )
                    self._write_telemetry(probe_res, "DEGRADED", "Required canary L7 DPI failure")
                    now = time.monotonic()
                    if self._dpi_fail_streak >= fail_threshold and (now - self._last_rotate_ts) >= rotate_cooldown:
                        self._macro_rotations += 1
                        self._last_rotate_ts = now
                        self._dpi_fail_streak = 0
                        next_strat = fallbacks[self._fallback_idx % len(fallbacks)] if fallbacks else None
                        self._fallback_idx += 1
                        self._active_override = next_strat
                        self._on_fallback_rounds = 0
                        self.log(f"Macro self-heal rotation #{self._macro_rotations} -> strategy={next_strat}")
                        eng, ok, msg = self.supervisor.start_primary(override_strategy_id=next_strat)
                        self._compiled_sig = self._compute_config_sig()
                        self.log(f"Rotated primary: engine={eng} ok={ok} ({msg})")
                        self._write_telemetry(probe_res, "ROTATED", f"Rotated to {next_strat}")

            except Exception as exc:
                self.log(f"Watchdog loop recovered from unexpected exception: {type(exc).__name__}: {exc}")

            sleep_sec = cooldown_interval if self._syn_cooldown else interval
            for _ in range(sleep_sec * 2):
                if not self._running:
                    break
                time.sleep(0.5)

        self.supervisor.stop_all()
        self.log("zapret-forge watchdog stopped.")
