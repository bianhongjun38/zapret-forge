"""Comprehensive unit & integration test suite for zapret-forge."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from zapret_forge.cf_pool import spread_by_subnet
from zapret_forge.config import (
    DEFAULT_CONFIG,
    atomic_write_json,
    list_snapshots,
    load_config,
    rollback_snapshot,
    save_config,
    validate_config,
)
from zapret_forge.crlf_bridge import PoolManager
from zapret_forge.integrate import migrate_winws_shield_config
from zapret_forge.nodes import apply_extracted_nodes, extract_nodes_from_text
from zapret_forge.privacy import audit_repo_privacy, mask_domain, mask_ip, mask_path, redact_secrets_text, sanitize_data
from zapret_forge.probes import probe_http, probe_tls
from zapret_forge.server import create_server
from zapret_forge.watchdog import ForgeWatchdog
from zapret_forge.strategies import (
    STRATEGY_VAULT,
    build_packet_flow,
    compile_byedpi_args,
    compile_spoofdpi_args,
    compile_winws1_args,
    compile_winws2_args,
    get_strategy,
    list_strategies,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestConfigAndSnapshots(unittest.TestCase):
    def test_default_config_valid(self) -> None:
        self.assertEqual(validate_config(DEFAULT_CONFIG), [])

    def test_save_snapshot_and_atomic_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "forge.json"
            atomic_write_json(cfg_path, DEFAULT_CONFIG)
            cfg, loaded_root = load_config(cfg_path)
            self.assertEqual(loaded_root, root.resolve())

            cfg["active_strategy"] = "flowseal_fakedsplit_ts"
            snap = save_config(cfg, cfg_path, snapshot_reason="unit-change")
            self.assertIsNotNone(snap)

            snaps = list_snapshots(cfg, loaded_root)
            self.assertEqual(len(snaps), 1)
            self.assertEqual(snaps[0]["active_strategy"], "campus_syndata_badseq")

            restored = rollback_snapshot(cfg_path, snaps[0]["id"])
            self.assertEqual(restored["active_strategy"], "campus_syndata_badseq")


class TestStrategyCompilerAndVisualizer(unittest.TestCase):
    def test_all_vault_strategies_compile_and_visualize(self) -> None:
        cfg, root = load_config(REPO_ROOT / "config" / "forge.example.json")
        # Enable all sets including udp-quic for exhaustive compile verification
        for s in cfg["sets"]:
            s["enabled"] = True

        # 1. Circular multi-set compile
        w2_circ = compile_winws2_args(cfg, root, allow_empty_sets=True)
        joined = " ".join(w2_circ)
        self.assertIn("--wf-tcp-in=", joined)
        self.assertIn("--wf-tcp-out=", joined)
        self.assertIn("--wf-udp-out=", joined)
        self.assertIn("--lua-desync=forge_circular:", joined)
        self.assertIn("strategy=1", joined)
        self.assertIn("strategy=4", joined)
        self.assertIn("payload=all", joined)
        self.assertIn("forge-allproto.lua", joined)
        self.assertIn("forge-telemetry.lua", joined)

        # 2. Every individual strategy compiles cleanly + produces valid Packet Flow IR
        for sid, spec in STRATEGY_VAULT.items():
            flow = build_packet_flow(spec)
            self.assertGreaterEqual(flow["packet_count"], 1, f"Empty flow for {sid}")
            # Guard against zapret2 fakedsplit single-pos resolve_pos bug
            for act in spec.actions:
                if act.func == "fakedsplit" and "pos" in act.params:
                    self.assertNotIn(",", act.params["pos"], f"fakedsplit takes single pos marker in {sid}")
            if spec.transport == "tcp":
                w2_single = compile_winws2_args(cfg, root, override_strategy_id=sid, allow_empty_sets=True)
                self.assertTrue(any("--lua-desync=" in x for x in w2_single))
                w1_single = compile_winws1_args(cfg, root, strategy_id=sid, allow_empty_sets=True)
                self.assertIn("--dpi-desync-any-protocol=1", w1_single)

        # 3. ByeDPI drops -K tls when tls_only=False (supporting non-TLS TCP)
        bd = compile_byedpi_args(cfg)
        self.assertNotIn("-K", bd)
        cfg["byedpi"]["tls_only"] = True
        self.assertIn("-K", compile_byedpi_args(cfg))

        # 4. SpoofDPI args
        sd = compile_spoofdpi_args(cfg)
        self.assertIn("--window-size", sd)

        # 5. Isolated --wf-raw-filter benchmark compile
        raw_args = compile_winws2_args(
            cfg,
            root,
            override_strategy_id="flowseal_fakedsplit_ts",
            raw_filter="outbound and (ip.DstAddr == 1.1.1.1 and tcp.DstPort == 443)",
            extra_target_ips=["1.1.1.1"],
            allow_empty_sets=True,
        )
        self.assertIn("--wf-priority=2000", raw_args)
        self.assertTrue(any(a.startswith("--wf-raw-filter=") for a in raw_args))

    def test_list_strategies_integrity(self) -> None:
        items = list_strategies()
        self.assertGreaterEqual(len(items), 12)
        for it in items:
            self.assertIn("packet_flow", it)
            self.assertEqual(it["id"], get_strategy(it["id"]).id)


class TestNodeExtractor(unittest.TestCase):
    def test_clash_yaml_multi_protocol_classification(self) -> None:
        sample_yaml = """
proxies:
  - { name: HK-AnyTLS, type: anytls, server: 198.51.100.1, port: 38545, sni: example.com }
  - { name: CF-PlainWS, type: vless, server: 198.51.100.2, port: 8880, network: ws, tls: false }
  - { name: Node-SS2022, type: ss, server: 198.51.100.3, port: 65000 }
  - { name: Node-Mieru-TCP, type: mieru, server: 198.51.100.4, port: 41004, transport: TCP }
  - { name: Node-Mieru-UDP, type: mieru, server: 198.51.100.5, port: 41005, transport: UDP }
  - { name: Node-Hy2, type: hysteria2, server: 198.51.100.6, port: 443 }
"""
        res = extract_nodes_from_text(sample_yaml, resolve_dns=False)
        self.assertEqual(res["total_nodes"], 6)
        self.assertEqual(res["counts"]["tls"], 1)
        self.assertEqual(res["counts"]["http"], 1)
        self.assertEqual(res["counts"]["unknown_tcp"], 2)
        self.assertEqual(res["counts"]["udp"], 2)
        self.assertEqual(res["ips"]["tls"], ["198.51.100.1"])
        self.assertEqual(sorted(res["ips"]["nontls"]), ["198.51.100.2", "198.51.100.3", "198.51.100.4"])
        self.assertEqual(sorted(res["ips"]["udp"]), ["198.51.100.5", "198.51.100.6"])


class TestCfSubnetSpread(unittest.TestCase):
    def test_spread_prioritizes_distinct_slash16_and_apac(self) -> None:
        rows = [
            {"ip": "104.17.1.1", "ok": True, "apac": True, "rtt_ms": 80},
            {"ip": "104.17.1.2", "ok": True, "apac": True, "rtt_ms": 81},
            {"ip": "172.64.2.1", "ok": True, "apac": True, "rtt_ms": 95},
            {"ip": "104.18.3.1", "ok": True, "apac": True, "rtt_ms": 99},
            {"ip": "104.17.9.9", "ok": False, "apac": True, "rtt_ms": 10},
        ]
        out = spread_by_subnet(rows, limit=3)
        prefixes = {r["ip"].rsplit(".", 2)[0] for r in out}
        self.assertEqual(prefixes, {"104.17", "172.64", "104.18"})


class TestWebServerSecurityAndApi(unittest.TestCase):
    def test_security_headers_csrf_and_api(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "forge.json"
            atomic_write_json(cfg_path, DEFAULT_CONFIG)
            srv, hub = create_server(cfg_path, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # 1. Index HTML carries strict CSP nonce + Trusted Types + security headers
                with urllib.request.urlopen(base + "/") as resp:
                    headers = dict(resp.headers.items())
                    html = resp.read().decode("utf-8")
                    self.assertIn("require-trusted-types-for 'script'", headers["Content-Security-Policy"])
                    self.assertEqual(headers["X-Frame-Options"], "DENY")
                    self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                    self.assertNotIn("__CSP_NONCE__", html)
                    self.assertIn(hub.csrf_token, html)

                # 2. Overview & Strategies API
                with urllib.request.urlopen(base + "/api/overview") as resp:
                    ov = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("compiled_winws2_preview", ov)
                with urllib.request.urlopen(base + "/api/strategies") as resp:
                    st = json.loads(resp.read().decode("utf-8"))
                    self.assertGreaterEqual(len(st["strategies"]), 12)

                # 3. POST without CSRF token MUST fail with 403
                req_no_csrf = urllib.request.Request(
                    base + "/api/snapshots/create",
                    data=b'{"reason":"hack"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_csrf)
                self.assertEqual(ctx.exception.code, 403)

                # 4. POST with valid CSRF token succeeds
                req_ok = urllib.request.Request(
                    base + "/api/snapshots/create",
                    data=b'{"reason":"valid-test"}',
                    headers={"Content-Type": "application/json", "X-Forge-Token": hub.csrf_token},
                    method="POST",
                )
                with urllib.request.urlopen(req_ok) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(body["ok"])

                # 5. DNS Rebinding protection: untrusted Host header MUST fail with 403
                req_rebind = urllib.request.Request(
                    base + "/api/overview",
                    headers={"Host": f"evil.attacker:{port}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_host:
                    urllib.request.urlopen(req_rebind)
                self.assertEqual(ctx_host.exception.code, 403)

                # 6. Fetch Metadata isolation: cross-site API GET MUST fail with 403
                req_xs = urllib.request.Request(
                    base + "/api/overview",
                    headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_xs:
                    urllib.request.urlopen(req_xs)
                self.assertEqual(ctx_xs.exception.code, 403)

                # 7. Privacy mode & sanitized export mask personal IPs & cert hashes
                with urllib.request.urlopen(base + "/api/export/sanitized") as resp:
                    san = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(san["privacy_mode"])
                    self.assertNotIn("203.0.113.10", json.dumps(san))

                # 8. Refusing non-loopback bind
                with self.assertRaises(ValueError):
                    create_server(cfg_path, host="0.0.0.0", port=0)
            finally:
                srv.shutdown()
                srv.server_close()


class TestSecurityPrivacyAndSsdStability(unittest.TestCase):
    def test_validate_config_blocks_lan_exposure_and_injections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = json.loads(json.dumps(DEFAULT_CONFIG))
            bad["byedpi"]["listen_host"] = "0.0.0.0"
            bad["sets"][0]["ports"] = "443;calc.exe"
            bad["sets"][0]["out_range"] = "-d10 --badflag"
            bad["sets"][0]["ipset_file"] = "../../Windows/System32/drivers/etc/hosts"
            bad["process_filter"]["applist_file"] = "../outside.txt"
            bad["canaries"][0]["http_host"] = "evil.com\r\nX-Injected: 1"
            errs = validate_config(bad, root=root)
            joined = " | ".join(errs)
            self.assertIn("loopback", joined)
            self.assertIn("ports", joined)
            self.assertIn("out_range", joined)
            self.assertIn("Path traversal", joined)
            self.assertIn("forbidden", joined)

    def test_privacy_masking_and_repo_audit_clean(self) -> None:
        self.assertEqual(mask_ip("198.51.100.42"), "198.51.*.*")
        self.assertEqual(mask_ip("127.0.0.1"), "127.0.0.1")
        self.assertEqual(mask_ip("223.5.5.5"), "223.5.5.5")
        self.assertEqual(mask_domain("sub.my-private-vps.xyz"), "***.m***s.xyz")
        self.assertEqual(mask_domain("cloudflare.com"), "cloudflare.com")
        self.assertEqual(mask_path("state/lists/targets-tls.txt"), "state/lists/targets-tls.txt")
        self.assertNotIn("alice", mask_path(r"C:\Users\alice\secret\forge.json").lower())
        fake_cred = "11111111" + "-2222-3333-4444-555555555555"
        sample_uri = "vless" + "://" + fake_cred + "@198.51.100.9:443?pbk=sample123"
        scrubbed = redact_secrets_text(sample_uri, mask_ips=True)
        self.assertNotIn("11111111", scrubbed)
        self.assertNotIn("sample123", scrubbed)
        self.assertIn("198.51.*.*", scrubbed)

        san = sanitize_data({"host": "198.51.100.9", "expected_cert_sha256": "deadbeef" * 8})
        self.assertEqual(san["host"], "198.51.*.*")
        self.assertEqual(san["expected_cert_sha256"], "<REDACTED>")

        # Real repository must pass zero-leak audit
        audit = audit_repo_privacy(REPO_ROOT)
        self.assertTrue(audit["ok"], f"Unexpected repo privacy findings: {audit['findings']}")

    def test_nodes_and_migration_write_only_to_gitignored_state_lists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = json.loads(json.dumps(DEFAULT_CONFIG))
            extracted = extract_nodes_from_text(
                "proxies:\n  - { name: Test, type: anytls, server: 198.51.100.77, port: 443 }\n",
                resolve_dns=False,
            )
            written = apply_extracted_nodes(cfg, root, extracted)
            self.assertEqual(written["primary-tls"], 1)
            self.assertTrue((root / "state" / "lists" / "targets-tls.txt").exists())
            self.assertFalse((root / "config" / "lists" / "targets-tls.txt").exists())
            self.assertEqual(cfg["sets"][0]["ipset_file"], "state/lists/targets-tls.txt")

    def test_probe_http_blocks_crlf_header_injection(self) -> None:
        r = probe_http("127.0.0.1", 1, http_host="example.com\r\nX-Evil: 1", timeout=0.2)
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"], "INVALID_HEADER_CHARS")

    def test_watchdog_ssd_telemetry_write_throttling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "forge.json"
            atomic_write_json(cfg_path, DEFAULT_CONFIG)
            wd = ForgeWatchdog(cfg_path)
            probe_sum = {
                "physical_source_ip": "198.51.100.1",
                "canaries": [{"id": "c1", "ok": True, "state": "OK"}],
            }
            wd._write_telemetry(probe_sum, "HEALTHY")
            mtime1 = wd.telemetry_path.stat().st_mtime_ns
            # Second identical HEALTHY tick within telemetry_flush_sec must NOT rewrite disk
            wd._write_telemetry(probe_sum, "HEALTHY")
            mtime2 = wd.telemetry_path.stat().st_mtime_ns
            self.assertEqual(mtime1, mtime2)
            # State change MUST flush immediately
            wd._write_telemetry(probe_sum, "DEGRADED", "fail")
            self.assertIn("DEGRADED", wd.telemetry_path.read_text(encoding="utf-8"))


class TestWinwsIntegrationAndCrlfPool(unittest.TestCase):
    def test_pool_manager_reads_both_forge_and_legacy_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "forge-pool.json"
            atomic_write_json(p1, {"pool": [{"ip": "104.17.1.1"}, {"ip": "172.64.2.2"}]})
            pm1 = PoolManager(p1)
            self.assertEqual(pm1.ips, ["104.17.1.1", "172.64.2.2"])

            p2 = Path(td) / "legacy-pool.json"
            atomic_write_json(p2, {"asia_ips": ["104.18.3.3"], "all_ips": ["104.18.3.3", "172.67.4.4"]})
            pm2 = PoolManager(p2)
            self.assertEqual(pm2.ips, ["104.18.3.3", "172.67.4.4"])

    def test_migrate_legacy_winws_shield_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            legacy_cfg = root / "old" / "watchdog.json"
            atomic_write_json(
                legacy_cfg,
                {
                    "engine": "winws2",
                    "wf_priority": 1200,
                    "primary_target": {"name": "HK", "host": "198.51.100.10", "port": 38545, "sni": "example.com"},
                    "secondary_target": {"enabled": True, "name": "JP", "host": "198.51.100.20", "port": 8880, "sni": "example.org"},
                    "byedpi": {"enabled": True, "listen_port": 13100},
                },
            )
            dst_cfg = root / "config" / "forge.json"
            rep = migrate_winws_shield_config(legacy_cfg, dst_cfg)
            self.assertEqual(rep["canaries"], 2)
            self.assertEqual(rep["tls_ips"], 2)
            migrated, _ = load_config(dst_cfg)
            self.assertEqual(validate_config(migrated), [])
            self.assertEqual(migrated["byedpi"]["listen_port"], 13100)

    def test_probe_tls_distinguishes_syn_timeout(self) -> None:
        # Unreachable closed localhost port fails at TCP connect -> SYN_TIMEOUT (never DPI_FAIL)
        r = probe_tls("127.0.0.1", 1, timeout=0.3)
        self.assertFalse(r["ok"])
        self.assertEqual(r["state"], "SYN_TIMEOUT")


if __name__ == "__main__":
    unittest.main()
