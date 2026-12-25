# Upstream Binaries Placement Guide

`zapret-forge` does not commit third-party precompiled `.exe` / `.sys` / `.dll` binaries into Git so every binary can be verified directly against official upstream releases.

Place upstream files into these directories before running `scripts/install-service.ps1`:

## 1. Primary Kernel Engine — `zapret2` (`v1.0.9+`, Recommended)
- Upstream: <https://github.com/bol-van/zapret2/releases> / <https://github.com/bol-van/zapret-win-bundle>
- Target folder: `bin/zapret2/`
  - `winws2.exe`
  - `WinDivert.dll`, `WinDivert64.sys`
  - `cygwin1.dll` (and required Cygwin DLLs from bundle)
  - `lua/zapret-lib.lua`, `lua/zapret-antidpi.lua`, `lua/zapret-auto.lua` (`zapret-auto.lua` enables in-kernel `circular` auto-rotation)

## 2. Fallback Kernel Engine — `zapret` (`v72.13`, Optional)
- Upstream: <https://github.com/bol-van/zapret/releases>
- Target folder: `bin/zapret/`
  - `winws.exe`, `WinDivert.dll`, `WinDivert64.sys`, `cygwin1.dll`

## 3. Orthogonal L7 User-Space Engine — `ByeDPI` (`v0.17.3+`, Recommended)
- Upstream: <https://github.com/hufrea/byedpi/releases>
- Target folder: `bin/byedpi/`
  - `ciadpi.exe`

## 4. Optional Go L7 Engine — `SpoofDPI` (`v1.8.2+`, Optional)
- Upstream: <https://github.com/xvzc/spoofdpi/releases>
- Target folder: `bin/spoofdpi/`
  - `spoofdpi.exe`
