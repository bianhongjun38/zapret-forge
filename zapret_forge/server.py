"""Hardened localhost-only Web Console & REST API server for zapret-forge.

Zero third-party dependencies (pure Python stdlib `http.server` + `threading`).
Security posture aligned with Modern Web Guidance:
  - Binds strictly to 127.0.0.1
  - Per-request cryptographic CSP nonce (`script-src 'nonce-...' 'strict-dynamic'`)
  - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `COOP: same-origin`,
    `CORP: same-origin`, `Referrer-Policy: no-referrer`, `Permissions-Policy`
  - CSRF token (`X-Forge-Token`) + `Sec-Fetch-Site` validation on all mutating POST routes
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .benchmark import is_windows_admin, run_smart_benchmark
from .boundary import run_boundary_probe
from .cf_pool import refresh_cf_pool
from .config import (
    UNSAFE_HEADER_RE,
    atomic_write_json,
    is_loopback_host,
    list_snapshots,
    load_config,
    resolve_path,
    rollback_snapshot,
    save_config,
    save_snapshot,
    strip_meta,
    validate_config,
)
from .crlf_bridge import run_bridge_selftest
from .engines import detect_available_engines, query_running_engines
from .integrate import read_legacy_winws_status, run_full_selfcheck
from .nodes import apply_extracted_nodes, extract_nodes_from_text
from .phase_monitor import probe_dpi_phase
from .privacy import audit_repo_privacy, redact_secrets_text, sanitize_data
from .probes import detect_physical_source_ip, probe_canary
from .strategies import (
    STRATEGY_VAULT,
    build_packet_flow,
    compile_byedpi_args,
    compile_winws1_args,
    compile_winws2_args,
    get_strategy,
    list_strategies,
)

UI_DIR = Path(__file__).resolve().parent / "ui"


class ForgeStateHub:
    """Thread-safe state coordinator for the Web Console & async diagnostic jobs."""

    def __init__(self, config_path: Path):
        self.config_path = config_path.resolve()
        self.csrf_token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()
        self.jobs: dict[str, dict[str, Any]] = {}

    def load(self) -> tuple[dict[str, Any], Path]:
        return load_config(self.config_path)

    def read_json_if_exists(self, path: Path) -> Any:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def get_overview(self, *, privacy: bool = False) -> dict[str, Any]:
        cfg, root = self.load()
        state_dir = resolve_path(root, cfg["paths"]["state_dir"])
        telemetry = self.read_json_if_exists(state_dir / "telemetry.json")
        boundary = self.read_json_if_exists(state_dir / "boundary-latest.json")
        bench = self.read_json_if_exists(state_dir / "benchmark-latest.json")
        cf_pool = self.read_json_if_exists(resolve_path(root, cfg["cf_pool"]["pool_file"]))

        # Also compile a safe dry-run command preview so user sees exact live winws2 command!
        compiled_v2: list[str] = []
        compile_err = ""
        try:
            compiled_v2 = compile_winws2_args(cfg, root, allow_empty_sets=True)
        except Exception as exc:
            compile_err = redact_secrets_text(str(exc))

        with self._lock:
            jobs_snapshot = {
                k: {
                    "name": v.get("name"),
                    "status": v.get("status"),
                    "started_at": v.get("started_at"),
                    "finished_at": v.get("finished_at"),
                    "error": redact_secrets_text(str(v.get("error", "")), mask_ips=privacy),
                }
                for k, v in self.jobs.items()
            }

        data: dict[str, Any] = {
            "version": __version__,
            "privacy_mode": privacy,
            "is_admin": is_windows_admin(),
            "physical_source_ip": detect_physical_source_ip(),
            "config_path": str(self.config_path),
            "config": strip_meta(cfg),
            "engines_available": detect_available_engines(cfg, root),
            "running_processes": query_running_engines(),
            "telemetry": telemetry,
            "legacy_winws": read_legacy_winws_status(cfg),
            "boundary": boundary,
            "benchmark": bench,
            "selfcheck": self.read_json_if_exists(state_dir / "selfcheck-latest.json"),
            "cf_pool": cf_pool,
            "snapshots": list_snapshots(cfg, root),
            "compiled_winws2_preview": " ".join(compiled_v2),
            "compile_error": compile_err,
            "jobs": jobs_snapshot,
        }
        return sanitize_data(data, root=root) if privacy else data

    def start_job(self, name: str, fn: Any) -> dict[str, Any]:
        with self._lock:
            existing = self.jobs.get(name)
            if existing and existing.get("status") == "running":
                return existing
            job = {"name": name, "status": "running", "started_at": time.strftime("%H:%M:%S"), "error": ""}
            self.jobs[name] = job

        def _worker() -> None:
            try:
                res = fn()
                with self._lock:
                    self.jobs[name] = {
                        "name": name,
                        "status": "done",
                        "finished_at": time.strftime("%H:%M:%S"),
                        "result": res,
                        "error": "",
                    }
            except Exception as exc:
                with self._lock:
                    self.jobs[name] = {
                        "name": name,
                        "status": "error",
                        "finished_at": time.strftime("%H:%M:%S"),
                        "error": redact_secrets_text(f"{type(exc).__name__}: {exc}"),
                    }

        threading.Thread(target=_worker, daemon=True).start()
        return job


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_handler(hub: ForgeStateHub) -> type[BaseHTTPRequestHandler]:
    class ForgeHTTPHandler(BaseHTTPRequestHandler):
        server_version = f"zapret-forge/{__version__}"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.settimeout(15.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            # Suppress noisy default stderr access logs
            return

        def _allowed_hosts(self) -> set[str]:
            port = self.server.server_address[1]
            return {
                "127.0.0.1",
                "localhost",
                "[::1]",
                f"127.0.0.1:{port}",
                f"localhost:{port}",
                f"[::1]:{port}",
            }

        def _verify_host_header(self) -> bool:
            """Defend against DNS rebinding attacks by strictly checking the Host header."""
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not host_hdr or host_hdr not in self._allowed_hosts():
                self._send_json({"error": "Blocked untrusted Host header (DNS rebinding protection)"}, 403)
                return False
            return True

        def _send_security_headers(self, nonce: str | None = None) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
            self.send_header("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")
            if nonce:
                csp = (
                    f"default-src 'self'; "
                    f"script-src 'nonce-{nonce}' 'strict-dynamic'; "
                    f"style-src 'self' 'unsafe-inline'; "
                    f"img-src 'self' data:; "
                    f"connect-src 'self'; "
                    f"object-src 'none'; "
                    f"base-uri 'none'; "
                    f"form-action 'none'; "
                    f"frame-ancestors 'none'; "
                    f"require-trusted-types-for 'script'"
                )
                self.send_header("Content-Security-Policy", csp)

        def _send_json(self, data: Any, status: int = 200) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_static(self, rel_path: str, content_type: str, inject_tokens: bool = False) -> None:
            fpath = (UI_DIR / rel_path).resolve()
            if not fpath.exists() or UI_DIR not in fpath.parents:
                self._send_json({"error": "Not found"}, 404)
                return
            nonce: str | None = None
            raw = fpath.read_bytes()
            if inject_tokens:
                nonce = base64.b64encode(os.urandom(16)).decode("ascii")
                html = raw.decode("utf-8")
                html = html.replace("__CSP_NONCE__", nonce).replace("__CSRF_TOKEN__", hub.csrf_token)
                raw = html.encode("utf-8")
            self.send_response(200)
            self._send_security_headers(nonce=nonce)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _verify_mutation_origin(self) -> bool:
            if not self._verify_host_header():
                return False
            site = self.headers.get("Sec-Fetch-Site", "")
            if site and site not in ("same-origin", "none"):
                self._send_json({"error": "Blocked cross-site request"}, 403)
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                port = self.server.server_address[1]
                allowed_origins = {
                    f"http://127.0.0.1:{port}",
                    f"http://localhost:{port}",
                    f"http://[::1]:{port}",
                }
                if origin not in allowed_origins:
                    self._send_json({"error": "Blocked untrusted Origin header"}, 403)
                    return False
            tok = self.headers.get("X-Forge-Token", "")
            if not secrets.compare_digest(tok, hub.csrf_token):
                self._send_json({"error": "Invalid or missing CSRF token"}, 403)
                return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 2 * 1024 * 1024:
                raise ValueError("Request body too large (max 2MB)")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            if not self._verify_host_header():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            privacy = (qs.get("privacy", ["0"])[0] or "0").lower() in ("1", "true", "yes")

            if path in ("/", "/index.html"):
                self._send_static("index.html", "text/html; charset=utf-8", inject_tokens=True)
                return
            if path == "/style.css":
                self._send_static("style.css", "text/css; charset=utf-8")
                return
            if path == "/app.js":
                self._send_static("app.js", "application/javascript; charset=utf-8")
                return

            # Fetch Metadata resource isolation on API routes (blocks cross-site non-navigation reads)
            fetch_site = self.headers.get("Sec-Fetch-Site", "")
            fetch_mode = self.headers.get("Sec-Fetch-Mode", "")
            if path.startswith("/api/") and fetch_site and fetch_site not in ("same-origin", "none"):
                if not (path == "/api/export/sanitized" and fetch_mode == "navigate"):
                    self._send_json({"error": "Blocked cross-site API read"}, 403)
                    return

            if path == "/api/overview":
                self._send_json(hub.get_overview(privacy=privacy))
                return
            if path == "/api/export/sanitized":
                payload = hub.get_overview(privacy=True)
                raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="zapret-forge-diagnostics-sanitized.json"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/privacy/audit":
                _, root = hub.load()
                self._send_json(audit_repo_privacy(root))
                return
            if path == "/api/strategies":
                self._send_json({"strategies": list_strategies()})
                return
            if path == "/api/compile":
                cfg, root = hub.load()
                out: dict[str, Any] = {}
                try:
                    out["winws2"] = compile_winws2_args(cfg, root, allow_empty_sets=True)
                except Exception as exc:
                    out["winws2_error"] = redact_secrets_text(str(exc), mask_ips=privacy)
                try:
                    out["winws1"] = compile_winws1_args(cfg, root, allow_empty_sets=True)
                except Exception as exc:
                    out["winws1_error"] = redact_secrets_text(str(exc), mask_ips=privacy)
                out["byedpi"] = compile_byedpi_args(cfg)
                self._send_json(sanitize_data(out, root=root) if privacy else out)
                return
            if path == "/api/logs":
                cfg, root = hub.load()
                log_file = resolve_path(root, cfg["paths"]["log_dir"]) / "watchdog.log"
                lines: list[str] = []
                if log_file.exists():
                    raw_lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-120:]
                    lines = [redact_secrets_text(line, mask_ips=privacy) for line in raw_lines]
                self._send_json({"lines": lines, "privacy_mode": privacy})
                return
            if path == "/api/jobs":
                with hub._lock:
                    snap = dict(hub.jobs)
                self._send_json({"jobs": sanitize_data(snap) if privacy else snap})
                return

            self._send_json({"error": f"Unknown route: {path}"}, 404)

        def do_POST(self) -> None:
            if not self._verify_mutation_origin():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": f"Bad JSON body: {exc}"}, 400)
                return

            if path == "/api/boundary/run":
                def _job() -> dict[str, Any]:
                    cfg, root = hub.load()
                    rep = run_boundary_probe()
                    atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "boundary-latest.json", rep)
                    return rep

                job = hub.start_job("boundary", _job)
                self._send_json(job, HTTPStatus.ACCEPTED)
                return

            if path == "/api/benchmark/run":
                mode = str(body.get("mode", "auto"))
                trials = max(1, min(5, int(body.get("trials", 2))))
                custom_targets = body.get("targets")

                def _job() -> dict[str, Any]:
                    cfg, root = hub.load()
                    rep = run_smart_benchmark(cfg, root, targets=custom_targets, mode=mode, trials=trials)
                    atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "benchmark-latest.json", rep)
                    return rep

                job = hub.start_job("benchmark", _job)
                self._send_json(job, HTTPStatus.ACCEPTED)
                return

            if path == "/api/strategy/apply":
                sid = str(body.get("strategy_id", "")).strip()
                chain = body.get("circular_chain")
                circular_enabled = body.get("circular_enabled")
                cfg, _ = hub.load()
                if sid:
                    if sid not in STRATEGY_VAULT:
                        self._send_json({"error": f"Unknown strategy: {sid}"}, 400)
                        return
                    cfg["active_strategy"] = sid
                    for s in cfg.get("sets", []):
                        if s.get("transport") == STRATEGY_VAULT[sid].transport:
                            s["strategy_id"] = sid
                if isinstance(chain, list) and len(chain) >= 2:
                    valid_chain = [x for x in chain if x in STRATEGY_VAULT]
                    if len(valid_chain) >= 2:
                        cfg["circular"]["strategies"] = valid_chain
                        for s in cfg.get("sets", []):
                            if s.get("id") == "primary-tls":
                                s["circular_strategies"] = valid_chain
                                s["strategy_mode"] = "circular"
                if isinstance(circular_enabled, bool):
                    cfg["circular_enabled"] = circular_enabled
                snap = save_config(cfg, hub.config_path, snapshot_reason=f"apply-{sid or 'circular'}")
                self._send_json({"ok": True, "snapshot": snap, "config": strip_meta(cfg)})
                return

            if path == "/api/sets/update":
                sets = body.get("sets")
                if not isinstance(sets, list):
                    self._send_json({"error": "sets must be a list"}, 400)
                    return
                cfg, root = hub.load()
                cfg["sets"] = sets
                if isinstance(body.get("process_filter"), dict):
                    cfg["process_filter"] = body["process_filter"]
                errs = validate_config(cfg, root=root)
                if errs:
                    self._send_json({"error": "; ".join(errs)}, 400)
                    return
                snap = save_config(cfg, hub.config_path, snapshot_reason="sets-update")
                self._send_json({"ok": True, "snapshot": snap, "config": strip_meta(cfg)})
                return

            if path == "/api/nodes/import":
                raw_text = str(body.get("text", ""))
                resolve_dns = bool(body.get("resolve_dns", True))
                apply_cfg = bool(body.get("apply", True))
                if not raw_text.strip():
                    self._send_json({"error": "Empty subscription / Clash YAML text"}, 400)
                    return
                extracted = extract_nodes_from_text(raw_text, resolve_dns=resolve_dns)
                written: dict[str, int] = {}
                if apply_cfg and extracted["total_nodes"] > 0:
                    cfg, root = hub.load()
                    written = apply_extracted_nodes(cfg, root, extracted)
                    save_config(cfg, hub.config_path, snapshot_reason="nodes-import")
                self._send_json({"ok": True, "extracted": extracted, "written": written})
                return

            if path == "/api/cf-pool/refresh":
                ws_host = str(body.get("ws_host", "")).strip()
                ws_path = str(body.get("ws_path", "/")).strip()
                try:
                    port = int(body.get("port", 8880))
                except (TypeError, ValueError):
                    self._send_json({"error": "Invalid port"}, 400)
                    return
                if not (1 <= port <= 65535) or UNSAFE_HEADER_RE.search(ws_host) or UNSAFE_HEADER_RE.search(ws_path):
                    self._send_json({"error": "Invalid CF pool parameters"}, 400)
                    return

                def _job() -> dict[str, Any]:
                    cfg, root = hub.load()
                    ranges = resolve_path(root, cfg["cf_pool"]["ranges_file"])
                    out = resolve_path(root, cfg["cf_pool"]["pool_file"])
                    return refresh_cf_pool(ranges, out, port=port, ws_host=ws_host, ws_path=ws_path)

                job = hub.start_job("cf_pool", _job)
                self._send_json(job, HTTPStatus.ACCEPTED)
                return

            if path == "/api/probe/canary":
                src_ip = detect_physical_source_ip()
                res = probe_canary(body, src_ip=src_ip)
                self._send_json({"ok": True, "physical_source_ip": src_ip, "result": res})
                return

            if path == "/api/snapshots/create":
                reason = str(body.get("reason", "manual"))
                cfg, root = hub.load()
                snap = save_snapshot(cfg, root, reason=reason)
                self._send_json({"ok": True, "snapshot": snap})
                return

            if path == "/api/snapshots/rollback":
                snap_id = str(body.get("snapshot_id", "")).strip()
                if not snap_id:
                    self._send_json({"error": "snapshot_id required"}, 400)
                    return
                try:
                    restored = rollback_snapshot(hub.config_path, snap_id)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, 400)
                    return
                self._send_json({"ok": True, "config": strip_meta(restored)})
                return

            if path == "/api/selfcheck/run":
                include_boundary = bool(body.get("include_boundary", True))
                include_bridge = bool(body.get("include_bridge", True))

                def _job() -> dict[str, Any]:
                    cfg, root = hub.load()
                    rep = run_full_selfcheck(
                        hub.config_path,
                        include_boundary=include_boundary,
                        include_bridge=include_bridge,
                    )
                    atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "selfcheck-latest.json", rep)
                    return rep

                job = hub.start_job("selfcheck", _job)
                self._send_json(job, HTTPStatus.ACCEPTED)
                return

            if path == "/api/bridge/test":
                cfg, root = hub.load()
                br = cfg.get("crlf_bridge", {})
                pool_path = resolve_path(root, cfg["cf_pool"]["pool_file"])
                res = run_bridge_selftest(
                    str(br.get("listen_host", "127.0.0.1")),
                    int(br.get("listen_port", 18880)),
                    pool_path,
                )
                self._send_json(res)
                return

            if path == "/api/phase/run":
                target = body.get("target")

                def _job() -> dict[str, Any]:
                    cfg, root = hub.load()
                    ciadpi = resolve_path(root, cfg["paths"]["ciadpi_exe"])
                    t = target or next(
                        (c for c in cfg.get("canaries", []) if c.get("host") and c.get("host") != "203.0.113.10"),
                        {"host": "1.1.1.1", "port": 443, "probe_mode": "tls", "sni": "cloudflare.com"},
                    )
                    return probe_dpi_phase(ciadpi, t, rounds=1)

                job = hub.start_job("phase", _job)
                self._send_json(job, HTTPStatus.ACCEPTED)
                return

            if path == "/api/visualize":
                sid = str(body.get("strategy_id", "campus_syndata_badseq"))
                if sid not in STRATEGY_VAULT:
                    self._send_json({"error": f"Unknown strategy: {sid}"}, 400)
                    return
                spec = get_strategy(sid)
                self._send_json({"strategy": spec.to_dict(), "packet_flow": build_packet_flow(spec)})
                return

            self._send_json({"error": f"Unknown POST route: {path}"}, 404)

    return ForgeHTTPHandler


def create_server(config_path: Path, host: str = "127.0.0.1", port: int = 17890) -> tuple[ThreadingHTTPServer, ForgeStateHub]:
    """Instantiate localhost-only HTTP server without blocking (great for tests & CLI)."""
    if not is_loopback_host(host):
        raise ValueError("Refusing to bind zapret-forge Web Console to non-loopback address.")
    hub = ForgeStateHub(config_path)
    server = _HardenedHTTPServer((host, port), _make_handler(hub))
    return server, hub


def serve_forever(config_path: Path, host: str = "127.0.0.1", port: int = 17890) -> None:
    server, _ = create_server(config_path, host=host, port=port)
    print(f"[zapret-forge] Web Console listening at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
