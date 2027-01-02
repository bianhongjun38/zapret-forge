"""Unified CLI for zapret-forge."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import webbrowser
from pathlib import Path
from typing import Any

from . import __version__
from .benchmark import run_smart_benchmark
from .boundary import run_boundary_probe
from .cf_pool import refresh_cf_pool
from .config import (
    atomic_write_json,
    list_snapshots,
    load_config,
    resolve_path,
    rollback_snapshot,
    save_config,
    validate_config,
)
from .crlf_bridge import run_bridge_selftest, run_bridge_server
from .engines import detect_available_engines, query_running_engines
from .integrate import (
    migrate_winws_shield_config,
    read_legacy_winws_status,
    run_full_selfcheck,
    sync_binaries_from_sources,
)
from .nodes import apply_extracted_nodes, extract_nodes_from_text
from .phase_monitor import probe_dpi_phase
from .privacy import audit_repo_privacy, install_git_precommit_hook, sanitize_data
from .probes import detect_physical_source_ip, probe_canary
from .server import serve_forever
from .strategies import (
    compile_byedpi_args,
    compile_winws1_args,
    compile_winws2_args,
    list_strategies,
)
from .watchdog import ForgeWatchdog


def _default_config_path() -> Path:
    repo = Path(__file__).resolve().parent.parent
    live = repo / "config" / "forge.json"
    if live.exists():
        return live
    return repo / "config" / "forge.example.json"


def _parse_cli_target(spec: str) -> dict[str, Any]:
    """Parse `host:port[:mode[:sni]]` into canary dict."""
    parts = spec.split(":")
    if len(parts) < 2:
        raise ValueError(f"Invalid target spec {spec!r}, expected host:port[:tls|http|tcp[:sni]]")
    host = parts[0].strip()
    port = int(parts[1].strip())
    mode = parts[2].strip().lower() if len(parts) >= 3 and parts[2].strip() else "tls"
    sni = parts[3].strip() if len(parts) >= 4 else ""
    return {
        "id": f"{host}:{port}",
        "name": f"{host}:{port} ({mode})",
        "host": host,
        "port": port,
        "probe_mode": mode,
        "sni": sni,
        "http_host": sni,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="forge.py",
        description="zapret-forge: Next-Gen Multi-Engine Anti-DPI Workbench & Self-Healing Guard",
    )
    parser.add_argument("--config", type=Path, default=_default_config_path(), help="Path to forge.json")
    parser.add_argument("--version", action="version", version=f"zapret-forge {__version__}")

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show engines, running processes, and latest telemetry")
    sub.add_parser("doctor", help="Validate config, binaries, ACL readability, and physical NIC")

    p_b = sub.add_parser("boundary", help="Run 6-dim Network Boundary & Middlebox TTL Hop Prober")
    p_b.add_argument("--tls-host", default="1.1.1.1")
    p_b.add_argument("--tls-port", type=int, default=443)
    p_b.add_argument("--tls-sni", default="cloudflare.com")
    p_b.add_argument("--tcp-target", default="", help="Optional raw non-TLS host:port to probe")
    p_b.add_argument("--save", action="store_true", help="Save report to state/boundary-latest.json")

    p_comp = sub.add_parser("compile", help="Dry-run compile winws2 / winws1 / ByeDPI command lines")
    p_comp.add_argument("--strategy", default="", help="Override single strategy id")
    p_comp.add_argument("--allow-empty", action="store_true", help="Compile even if IPSet files are empty")

    p_strat = sub.add_parser("strategies", help="List curated strategy vault with packet flow counts")
    p_strat.add_argument("--json", action="store_true", dest="as_json")

    p_bench = sub.add_parser("bench", help="Run Smart Blockcheck strategy matrix benchmark")
    p_bench.add_argument("--mode", choices=["auto", "winws2", "byedpi", "direct"], default="auto")
    p_bench.add_argument("--target", action="append", default=[], help="Target host:port[:tls|http|tcp[:sni]]")
    p_bench.add_argument("--trials", type=int, default=2)
    p_bench.add_argument("--save", action="store_true")

    p_nodes = sub.add_parser("import-nodes", help="Extract & classify TLS / Non-TLS / UDP proxy nodes")
    p_nodes.add_argument("input_file", type=Path, help="Clash YAML or share links file")
    p_nodes.add_argument("--no-dns", action="store_true")
    p_nodes.add_argument("--apply", action="store_true", help="Write Target Set IPSets & update config")

    p_cf = sub.add_parser("cf-pool", help="Scan & rank multi-subnet Cloudflare IPs from physical NIC")
    p_cf.add_argument("--port", type=int, default=8880)
    p_cf.add_argument("--ws-host", default="")
    p_cf.add_argument("--ws-path", default="/")
    p_cf.add_argument("--per-cidr", type=int, default=5)

    p_ui = sub.add_parser("ui", help="Start hardened localhost Web Console")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=17890)
    p_ui.add_argument("--open", action="store_true", help="Open browser automatically")

    sub.add_parser("run", help="Run hybrid dual-loop self-healing watchdog daemon")

    p_rb = sub.add_parser("rollback", help="List snapshots or rollback config to a snapshot id")
    p_rb.add_argument("snapshot_id", nargs="?", default="")

    p_probe = sub.add_parser("probe", help="Run single multi-protocol canary probe on physical NIC")
    p_probe.add_argument("target", help="host:port[:tls|http|tcp[:sni]]")

    p_sc = sub.add_parser("selfcheck", help="Run 7-stage end-to-end integration & link self-check")
    p_sc.add_argument("--no-boundary", action="store_true")
    p_sc.add_argument("--no-bridge", action="store_true")
    p_sc.add_argument("--save", action="store_true")

    p_int = sub.add_parser("integrate", help="Sync binaries & migrate config from existing winws / winws-dpi-shield")
    p_int.add_argument("--winws2-dir", type=Path, default=None, help="Source folder containing winws2.exe + lua/")
    p_int.add_argument("--winws1-dir", type=Path, default=None, help="Source folder containing winws.exe")
    p_int.add_argument("--byedpi-dir", type=Path, default=None, help="Source folder containing ciadpi.exe")
    p_int.add_argument("--legacy-config", type=Path, default=None, help="Path to winws-dpi-shield watchdog.json")
    p_int.add_argument("--cf-pool", type=Path, default=None, help="Path to existing pool-asia.json / cf-pool.json")

    p_br = sub.add_parser("bridge", help="Run or self-test RFC 7230 CRLF-prefix CF bridge")
    p_br.add_argument("--host", default="")
    p_br.add_argument("--port", type=int, default=0)
    p_br.add_argument("--test", action="store_true", help="Run /cdn-cgi/trace CRLF self-test")
    p_br.add_argument("--verbose", action="store_true")

    p_ph = sub.add_parser("phase", help="Run DPI STRICT/LOOSE phase monitor with orthogonal ByeDPI vectors")
    p_ph.add_argument("target", help="host:port[:tls|http|tcp[:sni]]")
    p_ph.add_argument("--rounds", type=int, default=1)
    p_ph.add_argument("--interval", type=int, default=10)

    p_pa = sub.add_parser("privacy-audit", help="Scan tracked/staged Git files for IP, secret, path, or mojibake leaks")
    p_pa.add_argument("--staged", action="store_true", help="Only scan staged Git files (for pre-commit hook)")
    p_pa.add_argument("--install-hook", action="store_true", help="Install local .git/hooks/pre-commit privacy guard")

    p_ex = sub.add_parser("export-sanitized", help="Export a 100%% IP/secret-redacted diagnostic JSON bundle")
    p_ex.add_argument("--out", type=Path, default=None, help="Output file path (prints JSON to stdout if omitted)")

    args = parser.parse_args(argv)
    cfg, root = load_config(args.config)

    if args.cmd == "status":
        print(
            json.dumps(
                {
                    "version": __version__,
                    "config": str(args.config.resolve()),
                    "physical_source_ip": detect_physical_source_ip(),
                    "engines_available": detect_available_engines(cfg, root),
                    "running_processes": query_running_engines(),
                    "legacy_winws": read_legacy_winws_status(cfg),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.cmd == "doctor":
        errs = validate_config(cfg)
        avail = detect_available_engines(cfg, root)
        phys = detect_physical_source_ip()
        print(f"zapret-forge v{__version__} Doctor")
        print(f"  Config       : {args.config.resolve()} ({'OK' if not errs else 'ERRORS: ' + '; '.join(errs)})")
        print(f"  Physical NIC : {phys or 'NOT DETECTED'}")
        print(f"  winws2       : available={avail['winws2']['available']} circular_ready={avail['winws2']['circular_ready']}")
        print(f"  winws (v1)   : available={avail['winws']['available']}")
        print(f"  ByeDPI       : available={avail['byedpi']['available']}")
        print(f"  SpoofDPI     : available={avail['spoofdpi']['available']}")
        return 1 if errs else 0

    if args.cmd == "boundary":
        custom = None
        if args.tcp_target and ":" in args.tcp_target:
            h, p = args.tcp_target.rsplit(":", 1)
            custom = (h.strip(), int(p.strip()))
        rep = run_boundary_probe(
            overseas_tls_host=args.tls_host,
            overseas_tls_port=args.tls_port,
            overseas_tls_sni=args.tls_sni,
            custom_tcp_target=custom,
        )
        if args.save:
            atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "boundary-latest.json", rep)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "compile":
        override = args.strategy or None
        w2 = compile_winws2_args(cfg, root, override_strategy_id=override, allow_empty_sets=args.allow_empty)
        w1 = compile_winws1_args(cfg, root, strategy_id=override, allow_empty_sets=args.allow_empty)
        bd = compile_byedpi_args(cfg, strategy_id=override)
        print("=== winws2 (zapret2 v1.0.9) ===")
        print(" ".join(w2))
        print("\n=== winws (zapret v72.13 fallback) ===")
        print(" ".join(w1))
        print("\n=== ciadpi (ByeDPI orthogonal L7) ===")
        print(" ".join(bd))
        return 0

    if args.cmd == "strategies":
        items = list_strategies()
        if args.as_json:
            print(json.dumps(items, indent=2, ensure_ascii=False))
        else:
            for it in items:
                print(
                    f"- {it['id']:28s} | {it['origin']:16s} | {it['transport'].upper():3s} "
                    f"| protos={','.join(it['protocols']):16s} | pkts={it['packet_flow']['packet_count']}"
                )
        return 0

    if args.cmd == "bench":
        targets = [_parse_cli_target(t) for t in args.target] if args.target else None
        rep = run_smart_benchmark(cfg, root, targets=targets, mode=args.mode, trials=args.trials)
        if args.save:
            atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "benchmark-latest.json", rep)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if args.cmd == "import-nodes":
        text = args.input_file.read_text(encoding="utf-8-sig")
        extracted = extract_nodes_from_text(text, resolve_dns=not args.no_dns)
        written = {}
        if args.apply and extracted["total_nodes"] > 0:
            written = apply_extracted_nodes(cfg, root, extracted)
            save_config(cfg, args.config, snapshot_reason="cli-import-nodes")
        print(json.dumps({"extracted": extracted["counts"], "ips": extracted["ips"], "written": written}, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "cf-pool":
        ranges = resolve_path(root, cfg["cf_pool"]["ranges_file"])
        out = resolve_path(root, cfg["cf_pool"]["pool_file"])
        rep = refresh_cf_pool(ranges, out, port=args.port, ws_host=args.ws_host, ws_path=args.ws_path, per_cidr=args.per_cidr)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "ui":
        if args.open:
            webbrowser.open(f"http://{args.host}:{args.port}")
        serve_forever(args.config, host=args.host, port=args.port)
        return 0

    if args.cmd == "run":
        wd = ForgeWatchdog(args.config)
        wd.run_forever()
        return 0

    if args.cmd == "rollback":
        if not args.snapshot_id:
            print(json.dumps(list_snapshots(cfg, root), indent=2, ensure_ascii=False))
            return 0
        rollback_snapshot(args.config, args.snapshot_id)
        print(f"Rolled back config to snapshot: {args.snapshot_id}")
        return 0

    if args.cmd == "probe":
        src_ip = detect_physical_source_ip()
        res = probe_canary(_parse_cli_target(args.target), src_ip=src_ip)
        print(json.dumps({"physical_source_ip": src_ip, "result": res}, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "selfcheck":
        rep = run_full_selfcheck(
            args.config,
            include_boundary=not args.no_boundary,
            include_bridge=not args.no_bridge,
        )
        if args.save:
            atomic_write_json(resolve_path(root, cfg["paths"]["state_dir"]) / "selfcheck-latest.json", rep)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("overall_ok") else 1

    if args.cmd == "integrate":
        sync_rep = sync_binaries_from_sources(
            root,
            winws2_src=args.winws2_dir,
            winws1_src=args.winws1_dir,
            byedpi_src=args.byedpi_dir,
        )
        mig_rep = None
        if args.legacy_config and args.legacy_config.exists():
            dst_cfg = root / "config" / "forge.json"
            mig_rep = migrate_winws_shield_config(args.legacy_config, dst_cfg, cf_pool_src=args.cf_pool)
        elif args.cf_pool and args.cf_pool.exists():
            dst_pool = resolve_path(root, cfg["cf_pool"]["pool_file"])
            dst_pool.parent.mkdir(parents=True, exist_ok=True)
            dst_pool.write_bytes(args.cf_pool.read_bytes())
        print(json.dumps({"binaries_synced": sync_rep, "config_migrated": mig_rep}, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "bridge":
        brcfg = cfg.get("crlf_bridge", {})
        host = args.host or str(brcfg.get("listen_host", "127.0.0.1"))
        port = args.port or int(brcfg.get("listen_port", 18880))
        pool_path = resolve_path(root, cfg["cf_pool"]["pool_file"])
        if args.test:
            res = run_bridge_selftest(host, port, pool_path)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        asyncio.run(run_bridge_server(host, port, pool_path, bind_physical=bool(brcfg.get("bind_physical", True)), verbose=args.verbose))
        return 0

    if args.cmd == "phase":
        ciadpi = resolve_path(root, cfg["paths"]["ciadpi_exe"])
        rep = probe_dpi_phase(ciadpi, _parse_cli_target(args.target), rounds=args.rounds, interval_sec=args.interval)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "privacy-audit":
        if args.install_hook:
            hook = install_git_precommit_hook(root)
            print(f"Installed Git pre-commit privacy guard at: {hook}")
        rep = audit_repo_privacy(root, staged_only=args.staged)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep["ok"] else 1

    if args.cmd == "export-sanitized":
        from .server import ForgeStateHub

        hub = ForgeStateHub(args.config)
        bundle = sanitize_data(hub.get_overview(privacy=True), root=root)
        if args.out:
            atomic_write_json(args.out, bundle)
            print(f"Saved sanitized diagnostic bundle to: {args.out}")
        else:
            print(json.dumps(bundle, indent=2, ensure_ascii=False))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
