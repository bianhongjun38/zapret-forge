# Changelog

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
