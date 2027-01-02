<div align="center">

# zapret-forge

**新一代 Windows 多引擎抗 DPI 融合工作台与静音系统托盘自愈系统**

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-34d399.svg?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0ea5e9.svg?style=flat-square" alt="Windows 10/11" />
  <a href="https://github.com/bianhongjun38/zapret-forge/releases/tag/v3.0.0"><img src="https://img.shields.io/badge/Rust%20Desktop-v3.0.0%20(3.99%20MB)-f97316.svg?style=flat-square" alt="Rust Desktop v3.0.0" /></a>
  <a href="https://github.com/bianhongjun38/zapret-forge/releases/tag/v1.2.0"><img src="https://img.shields.io/badge/Python%20Workbench-v1.2.0%20(Zero--Dep)-3b82f6.svg?style=flat-square" alt="Python v1.2.0" /></a>
  <img src="https://img.shields.io/badge/Privacy-Zero--Leak%20Shield-10b981.svg?style=flat-square" alt="Zero-Leak Privacy Shield" />
</p>

**单文件 3.99 MB 原生 Windows 11 桌面应用 + 静音托盘 · `winws2` 内核级毫秒自愈 · 全协议非 TLS 穿透 · SVG 报文时序可视化 · 6 维网络边界测绘**

[项目简介](#-一项目简介) · [实测效果](#-二实测效果与核心指标) · [快速上手](#-四双形态快速上手推荐-rust-单文件桌面版) · [与 winws-dpi-shield 配合教程](#-五与-winws-dpi-shield-配合使用完全教程) · [安全与隐私](#-六安全与隐私模型)

</div>

---

## 一、项目简介

`zapret-forge` 是面向 Windows 10/11（尤其是高严格度校园网、企业内网与多变 ISP DPI 环境）打造的**新一代多引擎抗 DPI 融合工作台与自愈守护系统**。

> **先说清楚**：本项目**不提供任何代理节点或订阅**。它运行在你本机后台，透明接管指定目标节点的握手与首包流量，解决 Clash / Mihomo / sing-box / Xray 节点在严苛 DPI 网络下出现的 **TLS 握手被重置、非 TLS 协议（SS/VMess/Mieru）全红失效、长流卡死、换网后频繁掉线** 等问题。

项目同时提供两种零冲突运行形态，共享同一套配置文件（`config/forge.json`）与内置 Web 控制台：
- **纯 Rust 原生 Windows 11 桌面与静音托盘版（`v3.0.0`，推荐）**：仅 **3.99 MB** 单文件 `.exe`，免安装 Python，内嵌 WebView2 无边框桌面窗口（QQ NT / Fluent 2 动效界面）与右下角静音托盘，完整 Web 控制台与自定义 Lua 插件，托盘右键即可实时切换策略、启停引擎与热重载。
- **零依赖 Python 工作台版（`v1.2.0`）**：纯 Python 3.10+ 标准库实现，零第三方 `pip` 依赖，适合脚本自动化、审计源码与 SYSTEM 计划任务部署。

### 融合了哪些标杆开源项目的核心能力？

| 吸收来源 | 吸收的核心能力 | 在 `zapret-forge` 中的落地 |
| :--- | :--- | :--- |
| **[bol-van/zapret2](https://github.com/bol-van/zapret2) v1.0.9** | Lua 5.5 内核级 `circular` 单主机自动轮换、`tls_client_hello_clone` 动态克隆真 JA3 握手、`hostfakesplit` / `fakedsplit` / `oob` / `wssize_fixer`、`--applist` 进程白名单、`--wf-raw-filter` | `strategies` 编译器 + `lua/forge-telemetry.lua` |
| **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) v2.0.0** | `--template`/`--import` 模块化排除、`tcp_ts=-600000` / `tcp_seq=-10000:tcp_ack=-66000:ip_id=zero` / `zero4` 诱饵、`:payload=all` 全协议覆盖、QUIC v2 伪造 Initial | 12 套融合策略库 + `lua/forge-allproto.lua` |
| **[DanielLavrushin/b4](https://github.com/DanielLavrushin/b4) v1.96** | 本地可视化 Web 控制台、**SVG 三泳道报文发送时序图（Packet Flow Visualizer）**、Target Sets 分组管理 | 嵌入式 Web 控制台（`zapret_forge/ui/`） |
| **[xvzc/spoofdpi](https://github.com/xvzc/spoofdpi) v1.8.2 & dpibreak** | **6 维网络边界与路径跳数测绘**：物理网卡直出 5 秒判定 `L4_UDP_DROP` vs `L7_UDP_DPI`、ICMP 可用性与精确 `ip_ttl` | `boundary` 模块 |
| **blockcheck2 & [AloofLibra/zator](https://github.com/AloofLibra/zator)** | **`--wf-raw-filter` 隔离式智能寻优（Smart Blockcheck）**（不中断当前上网）、多协议 `COVERAGE` 评分排行、配置快照与一键原子回滚 | `benchmark` + `config` 快照引擎 |
| **[hufrea/byedpi](https://github.com/hufrea/byedpi) v0.17.3** | 零驱动用户态 L7 正交逃生层（默认移除 `-K tls` 兼容非 TLS TCP，强制 `--conn-ip` 物理网卡直出防 TUN 环路） | `engines` + `probes` |
| **[winws-dpi-shield](https://github.com/bianhongjun38/winws-dpi-shield) v1.4.0** | 防毒化状态机（`SYN_TIMEOUT` 冻结轮换防拉黑）、RFC 7230 CRLF 透明桥接、Cloudflare `/16 & /24` WS 实测优选池、Windows 父目录安全 `icacls` 加固 | `watchdog` + `crlf_bridge` + `cf_pool` + `integrate` |

---

## 二、实测效果与核心指标

> 以下数据来自严苛校园网 / 企业级 DPI 环境连续多日稳定性验证与 GitHub Actions `windows-latest` 实机自动化测试：

| 维度 | 传统单引擎 / 盲轮换痛点 | `zapret-forge` 实测效果 |
| :--- | :--- | :--- |
| **单文件体积与后台开销** | 需常驻黑框终端，或依赖笨重运行环境 | Rust 原生桌面单文件仅 **`3.99 MB`**，零黑框，原生 WebView2 窗口 + 静音托盘常驻，免 Python 环境 |
| **策略切换与自愈速度** | 换策略需杀进程重启 `winws`，导致全局断流 | `winws2` 内核级 `forge_circular` **毫秒级单主机切策略**，其余健康连接零感知 |
| **防误切换 / 防拉黑** | 网络抖动或 IP 冷却时疯狂轮换触发更严封锁 | 精确区分 `SYN_TIMEOUT` 与 `DPI_FAIL` / `CERT_MISMATCH`，冷却期**零误轮换** |
| **非 TLS TCP 协议支持** | 上游默认跳过未知载荷，SS / VMess / Mieru 失效 | 自动编译 `:payload=all` / `--dpi-desync-any-protocol=1` / ByeDPI 非 TLS 模式，彻底消除盲区 |
| **网络边界精准诊断** | 盲目调试 QUIC/UDP 策略却不知被路由器 L4 丢弃 | 物理网卡直出约 **5 秒**完成 6 维测绘，诚实判定 `UDP_OPEN` / `L7_UDP_DPI` / `L4_UDP_DROP` 与安全 `ip_ttl` |
| **Cloudflare 边缘穿透** | 单网段优选被连坐封禁、明文 WS 被 27 KB 墙掐断 | `/16` + `/24` 多子网 diversity 排名 + RFC 7230 前导 CRLF 透明桥，实测 `/cdn-cgi/trace` 与 WS `200/101` 畅通 |
| **SSD 磁盘寿命保护** | 守护进程每 20–30 秒反复重写状态文件 | 稳态 `HEALTHY` 遥测默认 **180 秒节流落盘（减少约 86% SSD 写入）**，异常状态仍即时落盘 |
| **安全与隐私零泄露** | 截屏易露节点 IP、易误把私有配置提交到 Git | Web 控制台默认开启 **隐私打码开关** + 一键脱敏诊断导出 + Git 预提交钩子（CI 59 文件 **0 泄露**） |

### `zapret-forge` 与 `winws-dpi-shield` 怎么选？

| 对比项 | `zapret-forge`（本仓库 · 新一代旗舰） | [`winws-dpi-shield`](https://github.com/bianhongjun38/winws-dpi-shield)（轻量后台底座） |
| :--- | :--- | :--- |
| **核心定位** | **Rust 原生桌面 + 静音托盘 + 可视化全能工作台 + 全协议自愈系统** | **极简无界面 SYSTEM 后台看门狗 + 5 步快速上手** |
| **推荐运行形态** | 3.99 MB 单文件 `zapret-forge-windows-x86_64.exe`（免 Python，原生桌面 + 托盘）或 Python CLI | Python 3.10+ + PowerShell `shield.ps1` 计划任务 |
| **可视化与诊断** | 内置 Web 控制台、SVG 三泳道报文时序图、6 维边界测绘、隔离式 Smart Blockcheck | 纯命令行与日志 + 离线遥测图表 |
| **非 TLS TCP & Lua 自愈** | 完整支持 `:payload=all` 非 TLS 分组 + 内核级 `forge_circular` 毫秒轮换 | 以 TLS 节点护航 + 宏观看门狗轮换为主 |
| **最佳组合方式** | **两者原生互通**：可与 `winws-dpi-shield` 零断网共存体检，也可一条命令无缝迁移接管（见[第五节](#-五与-winws-dpi-shield-配合使用完全教程)） | 适合已装好 `winws-dpi-shield` 想保留底层稳连、同时用 `zapret-forge` 做可视化压测和调优的用户 |

---

## 三、核心架构与协议边界说明

```text
                ┌───────────────────────────────────────────────────────┐
                │   Rust 桌面 + 托盘 (3.99 MB) / Localhost Web 控制台   │
                │  隐私打码 · SVG 报文时序图 · 6维边界 · 智能寻优 · 回滚 │
                └──────────────────────────┬────────────────────────────┘
                                           │ 毫秒级热重载 (tokio::Notify / mtime)
      ┌────────────────────────────────────┼────────────────────────────────────┐
      ▼                                    ▼                                    ▼
┌───────────────────┐          ┌─────────────────────────┐          ┌───────────────────────┐
│ 6-Dim Boundary    │          │ Dual-Loop Watchdog      │          │ Smart Blockcheck      │
│ 物理网卡直出测绘   │          │ 快环: Lua circular (ms) │          │ --wf-raw-filter 隔离  │
│ UDP/ICMP/TTL 跳数 │          │ 慢环: 防毒化 Canary (s) │          │ COVERAGE+P50 自动寻优  │
└───────────────────┘          └────────────┬────────────┘          └───────────────────────┘
                                            │
        ┌───────────────────────────────────┼──────────────────────────────────┐
        ▼                                   ▼                                  ▼
┌────────────────────┐         ┌─────────────────────────┐        ┌──────────────────────────┐
│ winws2.exe (首选)   │ 自动降级 │ winws.exe (v72.13 备援) │ 正交备援│ ciadpi.exe (:13100)      │
│ zapret2 v1.0.9     │ ──────► │ any-protocol=1 兼容     │ ◄─────►│ + CRLF Bridge (:18880)   │
│ + forge-allproto   │         └─────────────────────────┘        │ 物理网卡直出 · 动态刷新IP │
│ + forge-telemetry  │                                            └──────────────────────────┘
└────────────────────┘
```

### 关于非 TLS TCP 与纯 UDP 协议的诚实说明
1. **非 TLS TCP（Shadowsocks / SS-2022 / VMess / Mieru-TCP / 明文 HTTP-WS）**：上游 `zapret2` 默认会跳过未知加密载荷。`zapret-forge` 在 `non-tls-tcp` 分组中自动注入 `--payload=all` 与 `:payload=all`（`winws` v1 补 `--dpi-desync-any-protocol=1`，ByeDPI 默认不加 `-K tls`），并在金丝雀探针中提供 `http` 与 `tcp` 32B 保持探测，真正打通非 TLS 协议。
2. **纯 UDP 协议（Hysteria2 / TUIC / WireGuard / QUIC）**：运行 6 维网络边界测绘会在 5 秒内自动区分：
   - **`L7_UDP_DPI`**（基础 UDP 可达、仅 QUIC 特征被拦）：开启 `udp-quic` 分组，使用 `flowseal_quic_v2_decoy` + `udplen` 绕过；
   - **`L4_UDP_DROP`**（路由器/防火墙直接在传输层丢弃海外或非 53 UDP）：**任何本机改包工具均无法绕过 L4 ACL 丢包**，此时保持 `udp-quic` 关闭，全部节点走 TCP 或通过支持 UDP 的 TCP 节点配置 `dialer-proxy` 链式转发。

---

## 四、双形态快速上手（推荐 Rust 单文件桌面版）

### 形态 1：Rust 原生 Windows 11 桌面与静音托盘版（推荐 · 免 Python / 零黑框）

1. **下载便携版 `.exe`**：从 [Releases v3.0.0](https://github.com/bianhongjun38/zapret-forge/releases/tag/v3.0.0) 下载 `zapret-forge-windows-x86_64.exe`（3.99 MB，可对照 `.sha256` 校验完整性）。
2. **准备底层引擎二进制**：新建纯英文目录（例如 `C:\tools\zapret-forge`），放入 `zapret-forge-windows-x86_64.exe`，并按 [`bin/README.md`](bin/README.md) 放入上游 `winws2.exe`（推荐）/ `winws.exe` / `ciadpi.exe`（**如果本机已装过 `winws-dpi-shield`，直接看[第五节一键同步](#模式-2一键迁移与零中断接管升级)**）。
3. **双击启动（原生桌面窗口 + 托盘驻留）**：
   - 程序无黑框启动，打开原生 WebView2 无边框桌面窗口（Win11 DWM 圆角、深浅色主题同步、QQ NT / Fluent 2 动效 UI），同时常驻右下角系统托盘；关闭窗口会隐藏到托盘，再次启动会聚焦已有窗口而不会重复运行（`--silent` 仅静默驻留托盘，`--headless` 仅运行本地 API + 守护）。首次运行会自动释放内置的 `lua/` 插件、`config/cf-official-ranges.txt`、`config/lists/exclude-private.txt` 与默认 `config/forge.json`。
   - **右键托盘盾牌图标**即可：
     - 显示主窗口 / 打开实时管理控制台（`http://127.0.0.1:17890`，默认开启隐私打码）
     - 一键启停后台抗 DPI 守护 / 热重载配置
     - 实时切换 12 套抗 DPI 策略 / 开关 `circular` / 开关 CRLF 桥接（`127.0.0.1:18880`）
     - 开启「开机静默自启」或选择「以管理员身份重启（启用 WinDivert 内核层）」
   - 命令行诊断：
     ```powershell
     .\zapret-forge-windows-x86_64.exe --doctor
     .\zapret-forge-windows-x86_64.exe --export-sanitized
     ```

### 形态 2：零依赖 Python 工作台版（命令行 & SYSTEM 计划任务）

```powershell
# 1. 健康体检与 6 阶段全链路自检
python forge.py doctor
python forge.py selfcheck --save

# 2. 导入 Clash / 订阅节点（自动分流 TLS / 非 TLS TCP / UDP 到 gitignored 的 state/lists/）
python forge.py import-nodes C:\path\to\clash-profile.yaml --apply

# 3. 启动本地 Web 控制台（或直接运行 .\forge.cmd ui --open 绕过 PowerShell 执行策略限制）
python forge.py ui --open

# 4. 隔离式 Smart Blockcheck 智能寻优（普通权限用 ByeDPI，管理员权限用 winws2 --wf-raw-filter 不中断上网）
python forge.py bench --target 1.1.1.1:443:tls:cloudflare.com --save

# 5. 安装加固版 SYSTEM 开机守护（管理员 PowerShell）
powershell -ExecutionPolicy Bypass -File .\scripts\install-service.ps1 -ConfigPath .\config\forge.json
```

---

## 五、与 `winws-dpi-shield` 配合使用完全教程

`zapret-forge` 与 [`winws-dpi-shield`](https://github.com/bianhongjun38/winws-dpi-shield) 在设计上**完全兼容、原生互通**，你可以根据当前使用阶段任选下面 3 种配合方式：

### 模式 1：零断网共存联动（`winws-dpi-shield` 底层护航 + `zapret-forge` 可视化体检与寻优）

**适用场景**：你已经部署好了 `winws-dpi-shield` 的 SYSTEM 计划任务并且当前联网稳定，不想停机重装，但想用 `zapret-forge` 的 **实时遥测面板、6 维网络边界测绘、SVG 报文可视化、隔离式 Smart Blockcheck 压测与 CF 多子网优选** 来给现有链路做体检和调优。

1. 保持 `winws-dpi-shield` 后台计划任务正常运行，无需停止。
2. 在 `zapret-forge` 的 `config/forge.json` 中填写 `legacy_winws.status_file`，指向 `winws-dpi-shield` 的状态快照路径：
   ```json
   "legacy_winws": {
     "status_file": "C:\\tools\\winws-dpi-shield\\logs\\watchdog-status.json"
   }
   ```
3. 启动 `zapret-forge-windows-x86_64.exe`（或运行 `python forge.py ui --open`），打开 `http://127.0.0.1:17890`：
   - **总览页**会自动展示 `winws-dpi-shield` 的实时运行引擎、各目标在线数、轮换次数与延迟；
   - 点击 **「运行全链路自检」** 可一次性检验配置/ACL、当前活跃引擎、ByeDPI 正交端口、CRLF 桥接与 6 维网络边界；
   - 在 **「智能策略寻优」** 中使用普通权限（ByeDPI 隔离）或管理员权限（`winws2 --wf-raw-filter` 单目标隔离），**全程不中断当前正在上网的 `winws-dpi-shield` 进程**！

---

### 模式 2：一键迁移与零中断接管升级（从 `winws-dpi-shield` 升级到 `zapret-forge`）

**适用场景**：希望把 `winws-dpi-shield` 里已经下载好的 `winws2`/`winws`/`ciadpi` 二进制、调好的节点配置和亚太 CF 优选池一键无损迁移到 `zapret-forge`，并切换到托盘实时管理或新一代 `circular` 内核自愈。

#### 第 1 步：一条命令自动同步二进制、节点配置与 CF 池（不污染 Git 跟踪目录）
```powershell
python forge.py integrate `
  --winws2-dir C:\tools\winws-dpi-shield\bin\zapret2 `
  --winws1-dir C:\tools\winws-dpi-shield\bin\zapret `
  --byedpi-dir C:\tools\winws-dpi-shield\bin\byedpi `
  --legacy-config C:\tools\winws-dpi-shield\config\watchdog.json `
  --cf-pool C:\tools\winws-dpi-shield\config\cf-pool.json
```
该命令会自动：
- 校验并复制可读的 `winws2.exe` / `WinDivert*` / `lua/*` / `winws.exe` / `ciadpi.exe` 到 `bin/`；
- 把原 `watchdog.json` 中的主备目标与 `airport-ips.txt` 自动转换为 `config/forge.json` 与 `.gitignore` 忽略的 `state/lists/targets-tls.txt`；
- 同步已有 CF 优选池到 `state/cf-pool.json`（原生兼容 `pool` 与 `asia_ips`/`all_ips` 双格式）。

#### 第 2 步：先验证 6 阶段全链路自检全绿
```powershell
python forge.py doctor
python forge.py selfcheck --save
python forge.py bridge --test
```
确认返回 `overall_ok: true` 后再执行接管，彻底避免盲切断网。

#### 第 3 步：选择接管方式（二选一）
- **方式 A（托盘实时管理，推荐）**：先在管理员 PowerShell 停用旧任务（`Stop-ScheduledTask -TaskName WinwsDpiShield-Watchdog; Disable-ScheduledTask -TaskName WinwsDpiShield-Watchdog`），然后右键以管理员身份运行 `zapret-forge-windows-x86_64.exe` 即可全程桌面 + 托盘可视化托管。
- **方式 B（SYSTEM 计划任务无界面接管）**：在管理员 PowerShell 中直接一条命令完成「停旧启新 + ACL 安全收口」：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\install-service.ps1 `
    -ConfigPath .\config\forge.json `
    -StopLegacyTask WinwsDpiShield-Watchdog
  ```

---

### 模式 3：三层正交抗断流 + Clash / Mihomo 联动配置

无论单独运行 `zapret-forge` 还是与 `winws-dpi-shield` 共享 CF 优选池，都推荐在 Clash Verge Rev / Mihomo Party 中按 [`config/mihomo-dual-engine.example.yaml`](config/mihomo-dual-engine.example.yaml) 组成**三层正交出站**：

```text
Clash / Mihomo 策略组 (fallback / url-test)
 ├── 1. 主链（最低延迟）：直出节点 ──────────► winws2 内核级 circular 毫秒自愈（零代理跳数）
 ├── 2. 正交备链（L7 逃生）：dialer-proxy ───► ByeDPI SOCKS5 (127.0.0.1:13100，物理网卡 --conn-ip 直出，支持非 TLS)
 └── 3. 边缘逃生（破 27KB 墙）：明文 WS ─────► RFC 7230 CRLF Bridge (127.0.0.1:18880，多子网 CF 优选池)
```

> **双池自动互通**：`zapret-forge` 的 `crlf_bridge` 同时兼容自身生成的 `state/cf-pool.json` 与 `winws-dpi-shield` 的 `pool-asia.json` / `cf-pool.json`，并且每 15 秒自动检测物理网卡 IP 切换（校园网 Wi-Fi ↔ 手机热点切换不断流）。

---

## 六、安全与隐私模型

- **零泄露隐私防护**：
  - Web 控制台默认开启 **「隐私打码」**（自动将节点/校园网 IP 脱敏为 `a.b.*.*`，隐藏自定义 SNI 域名、本机用户名路径与证书指纹），支持一键导出 100% 脱敏诊断包（`forge.py export-sanitized` / `zapret-forge-windows-x86_64.exe --export-sanitized`）。
  - 提供仓库泄露审计命令与 Git 预提交拦截钩子（`python forge.py privacy-audit --install-hook`），所有个人配置与节点 IPSet 严格隔离于 `.gitignore` 忽略的 `config/forge.json` 与 `state/lists/`。
- **本地服务纵深防御**：
  - Web 控制台、ByeDPI、CRLF 桥接与 SpoofDPI **强制仅绑定回环地址（`127.0.0.1` / `::1`）**，绝不向校园网局域网暴露代理端口。
  - 全路由校验 `Host` 白名单（防御 DNS Rebinding），`/api/*` 强制 `Sec-Fetch-Site` Fetch Metadata 隔离 + `Origin` + 常量时间 `X-Forge-Token` CSRF 校验；下发逐请求随机 CSP Nonce、`require-trusted-types-for 'script'`、`form-action 'none'`、`X-Frame-Options: DENY` 与 `COOP/CORP: same-origin`。
- **Windows 系统加固**：
  - 安装脚本仅对引擎二进制和 `.sys` 驱动施加 Defender 窄排除，并采用 **父目录 `(OI)(CI)` + 子项 `/reset`** 安全 ACL 模式同步锁定 `bin/`、`lua/` 与私有 `config/forge.json`、`state/`、`logs/`，杜绝空 DACL 崩溃。

## License & 合规声明

- 基于 [**MIT License**](LICENSE) 开源。
- 本项目仅用于网络协议研究、DPI 边界兼容性测试与个人自有服务器链路诊断，请严格遵守所在地区法律法规及所在网络管理规定。
