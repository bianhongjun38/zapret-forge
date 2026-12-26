# zapret-forge-tray (Rust Portable Windows Tray Edition)

Ultra-lightweight single-binary silent Windows system-tray application for **zapret-forge** — zero Python runtime required, zero black console window (`#![windows_subsystem = "windows"]`), built natively on GitHub Actions (`windows-latest`).

## Highlights
- **Silent Background System Tray**: Runs quietly in the Windows notification area with a live color-coded shield icon (Emerald = `HEALTHY`, Amber = `DEGRADED`/`SYN_COOLDOWN`, Sky = `STANDBY`).
- **Real-Time Live Management**: Switch any of the 12 anti-DPI strategies, toggle in-kernel `winws2` Lua `circular`, toggle the local RFC 7230 CRLF bridge (`127.0.0.1:18880`), toggle autostart, or open the embedded Web Console (`http://127.0.0.1:17890`) directly from the tray menu with instant in-process hot-reload.
- **Single Portable Executable**: Embeds the full hardened Web Console (`index.html`, `style.css`, `app.js`), custom `zapret2` Lua plugins (`forge-allproto.lua`, `forge-telemetry.lua`), Cloudflare official CIDR list, and private exclusion template inside one stripped `.exe`.
- **Zero-Leak Privacy & Security Hardened**:
  - Loopback-only binding, DNS Rebinding `Host` allowlist, Fetch Metadata (`Sec-Fetch-Site`) isolation, `Origin` + constant-time `X-Forge-Token` CSRF protection, per-request CSP Nonce + `require-trusted-types-for 'script'`.
  - Default-ON Privacy Shield in the Web Console, 1-click sanitized diagnostic export (`--export-sanitized`), and gitignored `state/lists/` isolation.
  - SSD-friendly telemetry write throttling (`telemetry_flush_sec = 180`), PID+TID atomic JSON writes, and dynamic physical-NIC IP refresh in the CRLF bridge.

## Usage
1. Download `zapret-forge-tray-windows-x86_64.exe` from GitHub Releases and verify its `.sha256` checksum.
2. Place it inside your `zapret-forge` directory (alongside `bin/` and `config/forge.json`) or any empty folder.
3. Double-click to run silently in the system tray (re-launching opens the live Web Console without creating duplicate instances).
4. Optional CLI diagnostics:
   ```powershell
   .\zapret-forge-tray-windows-x86_64.exe --doctor
   .\zapret-forge-tray-windows-x86_64.exe --export-sanitized
   ```
