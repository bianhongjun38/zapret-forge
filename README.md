# zapret-forge

**下一代 Windows 多引擎抗 DPI 融合工作台与自愈守护系统**

`zapret-forge` 把 2026 年整个抗 DPI 开源生态最硬核的工程演进拆解重组，零第三方 Python 依赖，在一个轻量、可审计的工程里提供 **内核级单主机自愈 + 全协议策略编译 + 报文时序可视化 + 6 维网络边界测绘 + 隔离式智能寻优**。

---

## 融合了哪些标杆项目的核心优点？

| 吸收来源 | 吸收的核心能力 | 在 `zapret-forge` 中的落地模块 |
| :--- | :--- | :--- |
| **[bol-van/zapret2](https://github.com/bol-van/zapret2) v1.0.9** | Lua 5.5 内核级 `circular` 单主机自动轮换、`tls_client_hello_clone` 动态克隆真 JA3 握手、`hostfakesplit` / `fakedsplit` / `oob` / `wssize_fixer`、`--applist` 进程白名单、`--wf-priority`、`--wf-raw-filter` | `zapret_forge/strategies.py` + `lua/forge-telemetry.lua` |
| **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) v2.0.0** | `--template`/`--import` 模块化排除、`tcp_ts=-600000` / `tcp_seq=-10000:tcp_ack=-66000:ip_id=zero` / `zero4` 诱饵、单分组覆盖 `tls + http + unknown (:payload=all)`、QUIC v2 伪造 Initial | `zapret_forge/strategies.py` + `lua/forge-allproto.lua` |
| **[DanielLavrushin/b4](https://github.com/DanielLavrushin/b4) v1.96** | 内置零依赖 Web 控制台、**SVG 报文发送时序图（Packet Flow Visualizer）**、Target Sets 分组策略 | `zapret_forge/server.py` + `zapret_forge/ui/` |
| **[xvzc/spoofdpi](https://github.com/xvzc/spoofdpi) v1.8.2 & dpibreak** | **6 维网络边界与路径跳数测绘**：物理网卡直出 3 秒判定 `L4_UDP_DROP` vs `L7_UDP_DPI`、ICMP 可达性、精确推荐 `ip_ttl` | `zapret_forge/boundary.py` |
| **blockcheck2 & [AloofLibra/zator](https://github.com/AloofLibra/zator)** | **`--wf-raw-filter` 隔离式智能策略寻优（Smart Blockcheck）**（不中断当前上网）、多协议 `COVERAGE` 评分排行、配置快照与一键原子回滚 | `zapret_forge/benchmark.py` + `zapret_forge/config.py` |
| **[hufrea/byedpi](https://github.com/hufrea/byedpi) v0.17.3** | 零驱动用户态 L7 正交逃生层（去掉硬编码 `-K tls`，完整支持非 TLS TCP），并在免管理员权限时直接支持策略隔离压测 | `zapret_forge/engines.py` + `zapret_forge/probes.py` |
| **实战加固经验** | 物理网卡源地址绑定（绕过 Clash/Mihomo TUN）、Clash/订阅全协议解析（含 `SS-2022` / `VMess` / `Mieru` / `AnyTLS` / `Hy2` / `TUIC`）、Cloudflare `/16 & /24` WS 实测优选池、Windows 安全父目录 `icacls` 防空 DACL 崩溃 | `zapret_forge/nodes.py` + `cf_pool.py` + `scripts/install-service.ps1` |

---

## 核心架构

```text
                       ┌─────────────────────────────────────────────┐
                       │     Localhost Web Console (127.0.0.1:17890) │
                       │  SVG 报文时序图 · 边界测绘 · 智能寻优 · 回滚 │
                       └──────────────────────┬──────────────────────┘
                                              │
        ┌─────────────────────────────────────┼─────────────────────────────────────┐
        ▼                                     ▼                                     ▼
┌────────────────────┐           ┌─────────────────────────┐           ┌────────────────────────┐
│  6-Dim Boundary    │           │  Dual-Loop Watchdog     │           │  Smart Blockcheck      │
│  物理网卡直出测绘   │           │  快环: Lua circular(ms) │           │  --wf-raw-filter 隔离  │
│  UDP/ICMP/TTL跳数  │           │  慢环: 多协议 Canary(s)  │           │  COVERAGE+P50 自动寻优  │
└────────────────────┘           └────────────┬────────────┘           └────────────────────────┘
                                              │
          ┌───────────────────────────────────┼──────────────────────────────────┐
          ▼                                   ▼                                  ▼
┌─────────────────────┐          ┌─────────────────────────┐         ┌───────────────────────┐
│  winws2.exe (首选)   │  自动降级 │  winws.exe (v72.13 备援) │  正交逃生│  ciadpi.exe / spoofdpi│
│  zapret2 v1.0.9     │ ───────► │  any-protocol=1 兼容    │ ◄──────►│  零驱动 L7 SOCKS5     │
│  + forge-allproto   │          └─────────────────────────┘         └───────────────────────┘
│  + forge-telemetry  │
└─────────────────────┘
```

---

## 关于非 TLS TCP 与纯 UDP 协议的诚实说明

1. **非 TLS TCP（Shadowsocks / SS-2022 / VMess / Mieru-TCP / 明文 HTTP-WS）**：
   - 上游 `zapret2` 的 `payload_check()` 默认只对已识别 L7（TLS/HTTP/QUIC）生效，会直接跳过未知加密载荷。
   - `zapret-forge` 为 `non-tls-tcp` 分组自动编译 `--payload=all` 与 `:payload=all`（`winws` v1 自动补 `--dpi-desync-any-protocol=1`，`ciadpi` 默认取消 `-K tls`），并在探针中提供 `http` 和 `tcp` 探测模式，彻底消除非 TLS 协议盲区。
2. **纯 UDP 协议（Hysteria2 / TUIC / WireGuard / QUIC）**：
   - 运行 `python forge.py boundary` 会在 3 秒内自动区分两种截然不同的网络环境：
     - **`L7_UDP_DPI`**（基础 UDP 可达，仅 QUIC/特征包被拦截）：启用 `udp-quic` 分组，由 `flowseal_quic_v2_decoy`（伪造 1200B QUIC v2 Initial + `udplen`）绕过。
     - **`L4_UDP_DROP`**（路由器/校园网防火墙在传输层直接 ACL 丢弃全部海外或非 53/123 UDP）：**任何本地改包工具都无法绕过路由器的 L4 丢包**。此时请保持 `udp-quic` 关闭，改走 TCP 协议或通过支持 UDP 的 TCP 节点配置 `dialer-proxy` 链式转发。

---

## 快速开始

### 1. 从现有 `winws-dpi-shield` / 本机 `zapret` 一键融合迁移
```powershell
# 自动同步本地 winws2 / winws / ByeDPI 二进制、CF 池并迁移旧 watchdog.json（私有配置保存在 gitignored 的 config/forge.json）
python forge.py integrate `
  --winws2-dir path\to\zapret2 `
  --winws1-dir path\to\zapret\binaries\windows-x86_64 `
  --byedpi-dir path\to\byedpi `
  --legacy-config path\to\winws-dpi-shield\config\watchdog.json `
  --cf-pool path\to\pool-asia.json
```

### 2. 全链路一键自检（配置/ACL/编译器/实时金丝雀/ByeDPI/CRLF桥接/6维边界）
```powershell
python forge.py doctor
python forge.py selfcheck --save
python forge.py bridge --test
```

### 3. 导入 Clash / 订阅节点（自动分流 TLS / 非 TLS TCP / UDP）
```powershell
python forge.py import-nodes path\to\clash-profile.yaml --apply
```

### 4. 打开本地 Web 控制台（含 SVG 报文可视化 & 智能寻优）
```powershell
python forge.py ui --open
# 或使用无需修改执行策略的批处理入口：.\forge.cmd ui --open
# 访问 http://127.0.0.1:17890
```

### 5. 运行隔离式 Smart Blockcheck 寻优
```powershell
# 普通权限：使用 ByeDPI 隔离压测或当前直出基线
python forge.py bench --target 1.1.1.1:443:tls:cloudflare.com --save

# 管理员 PowerShell：启用 winws2 --wf-raw-filter 隔离单目标压测（不打断当前上网！）
python forge.py bench --mode winws2 --target 1.1.1.1:443:tls:cloudflare.com --save
```

### 6. 安装加固版 SYSTEM 开机守护（管理员 PowerShell）
```powershell
.\scripts\install-service.ps1 -ConfigPath .\config\forge.json
# 若从旧版 zapret-watchdog 平滑切换，可附加：-StopLegacyTask zapret-watchdog
```

---

## 安全与隐私模型

- **零泄露隐私防护 (`zapret_forge/privacy.py`)**：
  - Web 控制台默认开启 **隐私打码开关**（自动脱敏 VPS/校园网 IP、自定义 SNI 域名、本机用户名路径与证书指纹），支持一键导出 100% 脱敏诊断包（`forge.py export-sanitized`）及 Git 提交前自动防泄露审计（`forge.py privacy-audit --install-hook`）。
  - 所有节点导入与旧配置迁移生成的真实 IPSet 与进程名单均写入 `.gitignore` 忽略的 `state/lists/`，绝不污染受 Git 跟踪的 `config/lists/` 模板。
- **Web 控制台与本地代理纵深防御**：
  - Web 控制台、ByeDPI、CRLF 桥接与 SpoofDPI **强制仅绑定回环地址（`127.0.0.1` / `::1`）**，杜绝校园网局域网暴露。
  - 强制校验 `Host` 白名单（防御 DNS Rebinding）、`Origin` + `Sec-Fetch-Site` Fetch Metadata 隔离 + `X-Forge-Token` 常量时间 CSRF 校验；启用逐请求随机 CSP Nonce、`require-trusted-types-for 'script'`、`form-action 'none'`、`X-Frame-Options: DENY`、`COOP/CORP: same-origin` 与全链路参数防注入校验。
- **长期稳定运行与 SSD 低写入优化**：
  - Watchdog 遥测状态未变化时自动节流落盘（默认 180 秒一次，较逐轮落盘减少约 86% 磁盘写入），异常状态变化仍立即落盘；配合 PID+TID 并发安全原子写、配置文件 mtime 缓存与崩溃指数退避。
  - Windows 服务安装脚本仅针对二进制与驱动施加 Defender 排除，并采用 **父目录 `(OI)(CI)` + 子项 `/reset`** 安全 ACL 模式同步锁定二进制目录与私有 `config/forge.json`、`state/`、`logs/`，根除空 DACL 崩溃风险。

## License

MIT
