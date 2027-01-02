# zapret-forge-tray (Rust Native Windows 11 Desktop & Tray Edition)

Ultra-lightweight single-binary native Windows desktop application + silent system tray for **zapret-forge** — zero Python runtime required, zero black console window (`#![windows_subsystem = "windows"]`), built natively on GitHub Actions (`windows-latest`).

## Highlights
- **Native Windows 11 Desktop Window (WebView2)**: Frameless tao + wry window with Win11 DWM rounded corners, dark/light theme sync, custom drag titlebar, QQ NT × Fluent 2 motion UI, Ctrl+K command palette, and single-instance focus handoff. Closing the window hides cleanly to the system tray.
- **Silent Background System Tray**: Runs quietly in the Windows notification area with a live color-coded shield icon (Emerald = `HEALTHY`, Teal = `COEXIST`, Amber = `DEGRADED`/`SYN_COOLDOWN`, Sky = `STANDBY`). Left-click toggles the main window; right-click opens the full menu.
- **Real-Time Live Management**: Show/focus the main window, open the fallback browser console, switch any of the 12 anti-DPI strategies, toggle in-kernel `winws2` Lua `circular`, toggle the local RFC 7230 CRLF bridge (`127.0.0.1:18880`), toggle autostart, or start/stop the daemon directly from the tray menu with instant in-process hot-reload.
- **Single Portable Executable**: Published as `zapret-forge-windows-x86_64.exe` (~3.99 MB); embeds the full hardened Web Console (`index.html`, `style.css`, `app.js`), custom `zapret2` Lua plugins (`forge-allproto.lua`, `forge-telemetry.lua`), Cloudflare official CIDR list, and private exclusion template inside one stripped `.exe`.
- **Zero-Leak Privacy & Security Hardened**:
  - Loopback-only binding, DNS Rebinding `Host` allowlist, Fetch Metadata (`Sec-Fetch-Site`) isolation, `Origin` + constant-time `X-Forge-Token` CSRF protection, per-request CSP Nonce + `require-trusted-types-for 'script'`.
  - Default-ON Privacy Shield in the Web Console, 1-click sanitized diagnostic export (`--export-sanitized`), and gitignored `state/lists/` isolation.
  - SSD-friendly telemetry write throttling (`telemetry_flush_sec = 180`), PID+TID atomic JSON writes, and dynamic physical-NIC IP refresh in the CRLF bridge.
- **Session-0 Coexistence Detection**: 3-signal detection (Toolhelp32 process scan + fresh legacy watchdog telemetry + ByeDPI loopback port probe) enters `COEXIST` standby when `winws-dpi-shield` or external `winws`/`winws2`/`ciadpi` is already running.

## Usage
1. Download `zapret-forge-windows-x86_64.exe` from GitHub Releases (v3.0.0+) and verify its `.sha256` checksum.
2. Place it inside your `zapret-forge` directory (alongside `bin/` and `config/forge.json`) or any empty folder.
3. Double-click to launch the native desktop window (also resident in the system tray; closing the window hides to tray, and re-launching focuses the existing window without creating duplicate instances). Use `--silent` to start hidden in the tray only.
4. Optional CLI diagnostics:
   ```powershell
   .\zapret-forge-windows-x86_64.exe --doctor
   .\zapret-forge-windows-x86_64.exe --export-sanitized
   ```
5. Build from source:
   ```powershell
   cargo build --manifest-path rust-tray/Cargo.toml --release
   ```
   Cargo outputs `rust-tray\target\release\zapret-forge-tray.exe`; CI publishes it as `zapret-forge-windows-x86_64.exe`.
