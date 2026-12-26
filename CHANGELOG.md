# Changelog

## v1.2.0 (2026-12-26)

### Security, Privacy & Long-Term Stability Hardening
- **Zero-Leak Privacy Engine (`zapret_forge/privacy.py`)**:
  - Added automatic IPv4 masking (`a.b.*.*`), custom domain/SNI masking, Windows user-path scrubbing, and share-link/KV credential redaction (`vless://`, `trojan://`, `ss://`, `uuid`, `password`, `pbk`, `cert_sha256`).
  - Added **Privacy Shield Switch (`隐私打码: 开/关`, enabled by default)** in the Web Console topbar so taking screenshots never exposes personal VPS or campus LAN IPs, plus 1-click **Export Sanitized Diagnostics** (`/api/export/sanitized` & `forge.py export-sanitized`) and **Repo Leak Audit** (`forge.py privacy-audit --install-hook` with automated `.git/hooks/pre-commit` blocking).
  - Relocated all imported/migrated live IPSets and `--applist` outputs exclusively to gitignored `state/lists/` (never overwriting tracked `config/lists/` templates).
- **Web Server & Config Injection Hardening (`server.py`, `config.py`, `benchmark.py`, `probes.py`, `nodes.py`)**:
  - Added strict `Host`-header allowlist (DNS Rebinding defense), `Origin` verification, Fetch Metadata (`Sec-Fetch-Site`) isolation on `/api/*` GETs, `form-action 'none'` CSP, `daemon_threads = True`, and 15s socket timeouts.
  - Hardened `validate_config()` to enforce loopback-only binding on ByeDPI / CRLF Bridge / SpoofDPI / Web UI (preventing campus LAN proxy exposure), workspace-confined relative paths (blocking `..` traversal), strict port/range/process-name regexes, IPv4 validation in WinDivert `--wf-raw-filter`, and CRLF HTTP header-injection guards.
  - Updated AliDNS DoH resolver in `nodes.py` to bypass system proxy (`ProxyHandler({})`) and use a neutral `User-Agent` (zero tool fingerprinting).
  - Hardened `scripts/install-service.ps1` to also lock private `config/forge.json`, `state/`, and `logs/` NTFS ACLs to `SYSTEM` + `Administrators` + current user only.
- **Long-Term Stability & SSD Wear Reduction (`watchdog.py`, `config.py`, `crlf_bridge.py`, `engines.py`)**:
  - Added SSD-friendly telemetry flush throttling (`telemetry_flush_sec=180`, cutting idle Watchdog disk writes by ~86% while still flushing immediately on any state change), mtime-cached safe config hot-reload (preserving last-known-good config on transient edit errors), and exponential crash-loop restart backoff.
  - Upgraded `atomic_write_json()` with PID+TID temp filenames and Windows `PermissionError` retry backoff to eliminate concurrent write races.
  - Upgraded `crlf_bridge.py` with dynamic physical NIC `src_ip` auto-refresh (survives Wi-Fi ↔ 5G switches without restart), `asyncio.Semaphore(256)` concurrency cap, loopback-only bind check, and clean `wait_closed()`.
  - Bounded `engines.py` stderr polling reads to 64 KB chunks so kernel log storms cannot spike RAM.

## v1.1.0 (2026-12-26)

### Deep Integration with `winws-dpi-shield` & Code Audit Hardening
- **Full-Chain Integration & Self-Check (`zapret_forge/integrate.py`)**: Added `forge.py integrate` (binary sync + legacy `watchdog.json` & `pool-asia.json` migration) and `forge.py selfcheck` (6-stage verification across config/ACL/WinDivert drivers, compiler dry-run, live processes & legacy `winws` coexistence, multi-protocol canaries + ByeDPI, CRLF Bridge `/cdn-cgi/trace`, and 6-dim boundary).
- **Fused RFC 7230 CRLF Bridge (`zapret_forge/crlf_bridge.py`)**: Evolved from `winws-dpi-shield` with dual pool schema support (`pool` + `asia_ips/all_ips`) and strict physical NIC `local_addr` binding (immune to Clash TUN loops), plus `scripts/install-bridge-task.ps1` and `forge.py bridge --test`.
- **Fused DPI Phase Monitor (`zapret_forge/phase_monitor.py`)**: Compares physical-NIC direct probes against orthogonal ByeDPI vectors (`--conn-ip` bound, ephemeral ports, TLS/HTTP/TCP).
- **Anti-Poisoning Watchdog & Hot-Reload (`zapret_forge/watchdog.py`, `probes.py`)**: Separated `SYN_TIMEOUT` (IP cooldown -> hold strategy, slower cadence) from `DPI_FAIL` / `CERT_MISMATCH` (trigger rotation), added live compiled-config hash hot-reload when edited via Web UI, auto-return to primary strategy after `primary_retry_rounds`, and 2 MB log rotation.
- **Critical Code-Audit Bug Fixes**:
  - Fixed `flowseal_fakedsplit_ts` `fakedsplit` parameter (`pos=1,midsld` -> `pos=midsld`) matching `zapret-antidpi.lua`'s single-marker `resolve_pos()`.
  - Fixed parent process file-descriptor leak on `winws2` stderr log handle in `engines.py` and added `WinDivert.dll`/`WinDivert64.sys` readability checks.
  - Added `require_auto_lua` guard in `compile_winws2_args` + `:payload=all` propagation for non-TLS circular sets + thread-safe `hub.jobs` snapshots in `server.py`.
  - Aligned default ByeDPI port to `13100` for drop-in compatibility with Clash/Mihomo `BYEDPI-SOCKS`, added `config/mihomo-dual-engine.example.yaml` and AliDNS `scripts/configure-doh.ps1`.
- **Web Console Enhancements**: Added 1-click Full-Chain Self-Check card, live legacy `winws` coexistence telemetry, and CRLF Bridge test button.

## v1.0.0 (2026-12-25)

### Initial Forge Release
- **Multi-Engine Strategy Vault & Compiler (`zapret_forge/strategies.py`)**: 12 curated strategies fusing `bol-van/zapret2 v1.0.9`, `Flowseal/zapret-discord-youtube v2.0.0`, campus-proven tactics, and all-protocol non-TLS rules (`:payload=all` / `--dpi-desync-any-protocol=1` / ByeDPI without `-K tls`).
- **Custom `zapret2` Lua 5.5 Plugins (`lua/`)**:
  - `forge-allproto.lua`: `forge_quic_v2_decoy` (RFC 9369 1200B QUIC v2 Initial decoy) and `forge_non_tls_guard` (unknown-payload TCP splitter).
  - `forge-telemetry.lua`: `forge_circular` wrapper emitting live `FORGE_ROTATE` events from in-kernel `zapret-auto.lua` rotations.
- **6-Dimensional Network Boundary & TTL Hop Prober (`zapret_forge/boundary.py`)**: Physical-NIC-bound sweep classifying `UDP_OPEN` / `L7_UDP_DPI` / `L4_UDP_DROP`, `ICMP_OPEN` / `L4_ICMP_DROP`, and safe `ip_ttl`.
- **Smart Blockcheck Auto-Discovery (`zapret_forge/benchmark.py`)**: Isolated `--wf-raw-filter` (`winws2`, Admin) and ephemeral-port `ByeDPI` (standard user) strategy benchmarking with `COVERAGE` + P50 latency ranking and 1-click circular chain forging.
- **Hardened Localhost Web Console (`zapret_forge/server.py`, `zapret_forge/ui/`)**: Zero-dependency dark/light workbench with interactive SVG Packet Flow Visualizer, Target Sets editor, AliDNS DoH node importer, CF multi-subnet pool refresher, and atomic config snapshot rollback.
- **Crash-Proof Dual-Loop Watchdog & Windows Hardening (`zapret_forge/watchdog.py`, `scripts/`)**: Real file-readability guard, automatic `winws2 -> winws -> ByeDPI` cascade, network-change re-probe, safe parent-only `icacls` locking, and SYSTEM Task Scheduler `RestartCount=5`.
