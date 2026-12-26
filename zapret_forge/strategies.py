"""Unified anti-DPI Strategy Vault, Multi-Engine Compiler, and Packet Flow Visualizer IR.

Synthesizes proven strategies from:
- bol-van/zapret2 v1.0.9 (Lua 5.5 circular orchestrator, tls_client_hello_clone,
  syndata, hostfakesplit, fakedsplit, fakeddisorder, oob, wssize_fixer, applist)
- Flowseal/zapret-discord-youtube v2.0.0 (tcp_ts=-600000, zero4 decoy,
  tcp_seq=-10000:tcp_ack=-66000:ip_id=zero, QUIC v2 decoy, all-protocol coverage)
- Campus/GFW empirical matrix (syndata+badseq, badsum+multisplit, TTL-limited fakes)
- ByeDPI (hufrea/byedpi) & SpoofDPI (xvzc/spoofdpi) user-space L7 orthogonal engines
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import ensure_applist_file, resolve_path


@dataclass(frozen=True)
class DesyncAction:
    """Single declarative packet-manipulation action in a strategy."""

    func: str  # syndata | tls_clone | fake | multisplit | multidisorder | fakedsplit | fakeddisorder | hostfakesplit | oob | wssize_fixer | quic_v2_decoy | udplen
    params: dict[str, str] = field(default_factory=dict)
    payload: str = ""  # override payload filter: "", "tls_client_hello", "http_req", "unknown", "all", "quic_initial"
    label: str = ""  # human-readable label for packet visualizer


@dataclass(frozen=True)
class StrategySpec:
    """Declarative multi-engine anti-DPI strategy specification."""

    id: str
    name: str
    origin: str  # Campus-Proven | Flowseal 2.0 | zapret2 Native | Hybrid All-Proto
    transport: str  # tcp | udp
    protocols: tuple[str, ...]  # ("tls", "http", "unknown") or ("quic",)
    summary: str
    stealth_rating: int  # 1..5 (lower overhead / cleaner wire profile)
    needs_inbound: bool  # True if wssize_fixer / oob / circular requires --wf-tcp-in
    actions: tuple[DesyncAction, ...]
    winws1_args: tuple[str, ...]  # zapret v72.13 fallback tokens
    byedpi_args: tuple[str, ...]  # ciadpi equivalent tactic tokens
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "origin": self.origin,
            "transport": self.transport,
            "protocols": list(self.protocols),
            "summary": self.summary,
            "stealth_rating": self.stealth_rating,
            "needs_inbound": self.needs_inbound,
            "tags": list(self.tags),
            "actions": [
                {
                    "func": a.func,
                    "params": dict(a.params),
                    "payload": a.payload,
                    "label": a.label,
                }
                for a in self.actions
            ],
            "winws1_preview": " ".join(self.winws1_args),
            "byedpi_preview": " ".join(self.byedpi_args),
        }


# Curated Strategy Vault fusing the strongest techniques across the entire zapret2 ecosystem
STRATEGY_VAULT: dict[str, StrategySpec] = {
    "campus_syndata_badseq": StrategySpec(
        id="campus_syndata_badseq",
        name="Syndata + BadSeq 假包 + SNI 多段切分",
        origin="Campus-Proven",
        transport="tcp",
        protocols=("tls", "http"),
        summary="在 TCP SYN 阶段即塞入伪造载荷扰乱状态机，再以错误序列号（badseq -10000）连发 6 个假 TLS ClientHello 毒化 DPI 缓冲区，随后在字节 1 与 midsld 切分真实握手。CQUET 校园网 11 小时零丢包实测主力。",
        stealth_rating=4,
        needs_inbound=False,
        actions=(
            DesyncAction("syndata", {"blob": "fake_default_tls"}, label="SYN + Fake TLS Payload"),
            DesyncAction(
                "fake",
                {"blob": "fake_default_tls", "tcp_seq": "-10000", "repeats": "6"},
                label="Fake ClientHello x6 (badseq -10000)",
            ),
            DesyncAction(
                "multisplit",
                {"pos": "1,midsld"},
                label="Real Handshake Split @ 1, midsld",
            ),
        ),
        winws1_args=(
            "--dpi-desync=syndata,fake,multisplit",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=6",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-o1", "-s1", "-f-1", "-r1+s", "-An"),
        tags=("recommended", "tls", "campus", "low-latency"),
    ),
    "flowseal_fakedsplit_ts": StrategySpec(
        id="flowseal_fakedsplit_ts",
        name="Flowseal 2.0 错误时间戳 + FakedSplit",
        origin="Flowseal 2.0",
        transport="tcp",
        protocols=("tls", "http"),
        summary="采用 TCP 时间戳偏移诱饵（tcp_ts=-600000、ip_id=zero）配合随机化 TLS 假包与围绕 sld/midsld 的 FakedSplit，专克屏蔽 badsum 或重写序列号的深度状态检测设备。",
        stealth_rating=5,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "fake",
                {
                    "blob": "fake_default_tls",
                    "tls_mod": "rnd,dupsid,sni=www.bing.com",
                    "tcp_ts": "-600000",
                    "ip_id": "zero",
                    "repeats": "5",
                },
                label="Fake TLS x5 (BadTS -600k + DupSID)",
            ),
            DesyncAction(
                "fakedsplit",
                {
                    "pos": "midsld",
                    "tcp_ts": "-600000",
                    "ip_id": "zero",
                    "nofake4": "",
                    "repeats": "4",
                },
                label="FakedSplit @ midsld (BadTS)",
            ),
        ),
        winws1_args=(
            "--dpi-desync=fake,fakedsplit",
            "--dpi-desync-fooling=ts",
            "--dpi-desync-repeats=5",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-s1", "-d1", "-o1+s", "-An"),
        tags=("recommended", "flowseal", "badts", "tls"),
    ),
    "zapret2_tls_clone_seq": StrategySpec(
        id="zapret2_tls_clone_seq",
        name="动态克隆真 TLS (JA3) + SeqOvl 重叠切分",
        origin="zapret2 Native",
        transport="tcp",
        protocols=("tls",),
        summary="实时克隆当前连接的真实 ClientHello（完整保留真实 JA3 / 加密套件 / 扩展，仅替换 SNI 为诱饵域名），配合 zero4 + BadSeq/BadAck 假包与序列号重叠分片，极难被指纹识别。",
        stealth_rating=5,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "tls_client_hello_clone",
                {
                    "blob": "cloned_ch",
                    "fallback": "fake_default_tls",
                    "sni_del": "",
                    "sni_first": "www.microsoft.com",
                },
                payload="tls_client_hello",
                label="Clone Real JA3 ClientHello (SNI Swapped)",
            ),
            DesyncAction(
                "fake",
                {
                    "blob": "zero4",
                    "tcp_seq": "-10000",
                    "tcp_ack": "-66000",
                    "ip_id": "zero",
                    "repeats": "4",
                },
                payload="tls_client_hello",
                label="Zero4 Decoy x4 (BadSeq+BadAck)",
            ),
            DesyncAction(
                "fake",
                {
                    "blob": "cloned_ch",
                    "tcp_seq": "-10000",
                    "tcp_ack": "-66000",
                    "ip_id": "zero",
                    "repeats": "5",
                },
                payload="tls_client_hello",
                label="Cloned TLS Fake x5 (Real JA3!)",
            ),
            DesyncAction(
                "multisplit",
                {"pos": "1,sld+1,endhost-1", "seqovl": "2", "ip_id": "zero"},
                payload="tls_client_hello",
                label="SeqOvl Multisplit across SNI",
            ),
        ),
        winws1_args=(
            "--dpi-desync=fake,multisplit",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=6",
            "--dpi-desync-split-pos=1,midsld",
            "--dpi-desync-split-seqovl=2",
        ),
        byedpi_args=("-f-1", "-r1+s", "-s1", "-An"),
        tags=("recommended", "stealth", "ja3-clone", "tls"),
    ),
    "campus_badsum_disorder": StrategySpec(
        id="campus_badsum_disorder",
        name="Syndata + 错误校验和假包 + 乱序发送",
        origin="Campus-Proven",
        transport="tcp",
        protocols=("tls", "http"),
        summary="发送错误 TCP 校验和的假包（目标服务器网卡静默丢弃、无状态 DPI 照单全收），并将真实握手分段按逆序（multidisorder）发出，迫使无重组能力的中间盒失效。",
        stealth_rating=3,
        needs_inbound=False,
        actions=(
            DesyncAction("syndata", {"blob": "fake_default_tls"}, label="SYN + Fake TLS Payload"),
            DesyncAction(
                "fake",
                {"blob": "fake_default_tls", "badsum": "", "repeats": "6"},
                label="Fake ClientHello x6 (BadSum)",
            ),
            DesyncAction(
                "multidisorder",
                {"pos": "1,midsld"},
                label="Reverse-Order Split @ 1, midsld",
            ),
        ),
        winws1_args=(
            "--dpi-desync=syndata,fake,multidisorder",
            "--dpi-desync-fooling=badsum",
            "--dpi-desync-repeats=6",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-d1", "-d3+s", "-f-1", "-An"),
        tags=("campus", "badsum", "disorder"),
    ),
    "flowseal_hostfake_alt": StrategySpec(
        id="flowseal_hostfake_alt",
        name="HostFakeSplit（外科手术级 SNI 夹心）",
        origin="Flowseal 2.0",
        transport="tcp",
        protocols=("tls", "http"),
        summary="精准定位 SNI / Host 字节区间，在真实域名前后交错插入随机伪造域名并在 midhost 处二次切分与尾部乱序，对精细化 SNI 提取器命中率极高。",
        stealth_rating=5,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "hostfakesplit",
                {
                    "host": "cdn.cloudflare.net",
                    "midhost": "midsld",
                    "disorder_after": "",
                    "tcp_seq": "-10000",
                    "tcp_ack": "-66000",
                    "repeats": "4",
                },
                label="HostFakeSplit (Decoy SNI Interleave)",
            ),
        ),
        winws1_args=(
            "--dpi-desync=hostfakesplit",
            "--dpi-desync-hostfakesplit-mod=host=cdn.cloudflare.net",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=4",
        ),
        byedpi_args=("-o1", "-s1+s", "-r1+s", "-An"),
        tags=("flowseal", "sni-surgical", "tls", "http"),
    ),
    "campus_ttl_multisplit": StrategySpec(
        id="campus_ttl_multisplit",
        name="精确低 TTL 假包 + 多段切分（跳数自校准）",
        origin="Campus-Proven",
        transport="tcp",
        protocols=("tls", "http"),
        summary="利用低 IP TTL（默认 3，可由 6 维边界测绘自动校准跳数）让假包刚好穿过校园网 DPI 后在公网路由中自动消亡，完全不触达目标服务器，服务端零协议异常。",
        stealth_rating=4,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "fake",
                {
                    "blob": "fake_default_tls",
                    "tls_mod": "rnd,dupsid",
                    "ip_ttl": "3",
                    "repeats": "5",
                },
                label="Low-TTL Fake x5 (TTL=3 dies after DPI)",
            ),
            DesyncAction(
                "multisplit",
                {"pos": "1,midsld"},
                label="Clean Multisplit @ 1, midsld",
            ),
        ),
        winws1_args=(
            "--dpi-desync=fake,multisplit",
            "--dpi-desync-ttl=3",
            "--dpi-desync-repeats=5",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-t3", "-f-1", "-s1", "-An"),
        tags=("ttl", "clean-server"),
    ),
    "zapret2_oob_urgent": StrategySpec(
        id="zapret2_oob_urgent",
        name="TCP 紧急指针 (URG/OOB) 隐藏字节注入",
        origin="zapret2 Native",
        transport="tcp",
        protocols=("tls", "http"),
        summary="在 SNI / Host 中间插入 1 字节 TCP 带外紧急数据（TH_URG）：DPI 拼接出被破坏的错误域名，而目标操作系统内核协议栈会自动剥离该紧急字节，无损还原真实握手。",
        stealth_rating=5,
        needs_inbound=True,
        actions=(
            DesyncAction(
                "oob",
                {"char": "a", "urp": "midsld"},
                label="TCP URG OOB Byte @ midsld",
            ),
        ),
        winws1_args=(
            "--dpi-desync=split2",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-o1", "-O1", "-An"),
        tags=("oob", "urgent", "stealth"),
    ),
    "zapret2_wssize_fixer": StrategySpec(
        id="zapret2_wssize_fixer",
        name="WSSize 窗口压缩 + 握手后自动恢复满速",
        origin="zapret2 Native",
        transport="tcp",
        protocols=("tls",),
        summary="握手阶段临时压小 TCP 接收窗口（1:6）迫使服务器把 ServerHello 与证书拆成极小分片躲避下行审查；通过 d2 截断点后由 wssize_fixer 自动放大窗口恢复满速下载。",
        stealth_rating=5,
        needs_inbound=True,
        actions=(
            DesyncAction(
                "wssize_fixer",
                {"wsize": "1", "scale": "6", "cutoff": "d2"},
                label="Shrink Win=1:6 -> Auto-Restore after d2",
            ),
            DesyncAction(
                "multisplit",
                {"pos": "1,midsld"},
                label="ClientHello Split @ 1, midsld",
            ),
        ),
        winws1_args=(
            "--wssize",
            "1:6",
            "--dpi-desync=multisplit",
            "--dpi-desync-split-pos=1,midsld",
        ),
        byedpi_args=("-s1", "-An"),
        tags=("wssize", "serverhello", "youtube"),
    ),
    "allproto_syndata_multisplit": StrategySpec(
        id="allproto_syndata_multisplit",
        name="全协议非 TLS 穿透（SS / VMess / Mieru / HTTP）",
        origin="Hybrid All-Proto",
        transport="tcp",
        protocols=("tls", "http", "unknown"),
        summary="显式声明 :payload=all 突破 zapret2 默认跳过未知协议的限制，对 Shadowsocks、SS-2022、VMess、Mieru-TCP 及明文 HTTP-WS 首包施加 Syndata + BadSeq 假包 + 字节 2/12 切分。",
        stealth_rating=4,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "syndata",
                {"blob": "fake_default_http"},
                label="SYN + Decoy HTTP Payload",
            ),
            DesyncAction(
                "fake",
                {
                    "blob": "fake_default_http",
                    "tcp_seq": "-10000",
                    "tcp_ack": "-66000",
                    "ip_id": "zero",
                    "repeats": "5",
                    "payload": "all",
                },
                payload="all",
                label="All-Proto Fake x5 (:payload=all)",
            ),
            DesyncAction(
                "multisplit",
                {"pos": "2,12", "payload": "all"},
                payload="all",
                label="All-Proto Split @ byte 2, 12",
            ),
        ),
        winws1_args=(
            "--dpi-desync=syndata,fake,multisplit",
            "--dpi-desync-any-protocol=1",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=5",
            "--dpi-desync-split-pos=2",
        ),
        byedpi_args=("-s1", "-o1", "-f-1", "-An"),
        tags=("recommended", "non-tls", "all-proto", "ss", "vmess", "mieru", "http"),
    ),
    "allproto_fakedsplit_ts": StrategySpec(
        id="allproto_fakedsplit_ts",
        name="全协议非 TLS 备援（错误时间戳 + FakedSplit）",
        origin="Hybrid All-Proto",
        transport="tcp",
        protocols=("tls", "http", "unknown"),
        summary="当网络剥离 SYN 载荷时的非 TLS 主力备援：结合 zero4 错误时间戳假包（-600000）与字节 3 FakedSplit，全程携带 :payload=all 覆盖所有未知加密 TCP 协议。",
        stealth_rating=5,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "fake",
                {
                    "blob": "zero4",
                    "tcp_ts": "-600000",
                    "ip_id": "zero",
                    "repeats": "6",
                    "payload": "all",
                },
                payload="all",
                label="Zero4 BadTS Fake x6 (:payload=all)",
            ),
            DesyncAction(
                "fakedsplit",
                {
                    "pos": "3",
                    "tcp_ts": "-600000",
                    "ip_id": "zero",
                    "nofake4": "",
                    "repeats": "4",
                    "payload": "all",
                },
                payload="all",
                label="All-Proto FakedSplit @ byte 3",
            ),
        ),
        winws1_args=(
            "--dpi-desync=fake,fakedsplit",
            "--dpi-desync-any-protocol=1",
            "--dpi-desync-fooling=ts",
            "--dpi-desync-repeats=5",
            "--dpi-desync-split-pos=3",
        ),
        byedpi_args=("-s2", "-d1", "-An"),
        tags=("non-tls", "all-proto", "badts"),
    ),
    "http_crlf_methodeol": StrategySpec(
        id="http_crlf_methodeol",
        name="明文 HTTP/WS 前置 CRLF + Host 切分",
        origin="zapret2 Native",
        transport="tcp",
        protocols=("http",),
        summary="在内核层直接于 HTTP 方法前插入空白 CRLF（http_methodeol）并切分 Host 头，零代理延迟复现 Cloudflare 明文 WebSocket 的 CRLF 绕过效果。",
        stealth_rating=5,
        needs_inbound=False,
        actions=(
            DesyncAction("http_methodeol", {}, payload="http_req", label="Prepend CRLF (http_methodeol)"),
            DesyncAction(
                "multisplit",
                {"pos": "host+1,midsld", "payload": "http_req"},
                payload="http_req",
                label="Split HTTP Host Header",
            ),
        ),
        winws1_args=(
            "--dpi-desync=multisplit",
            "--dpi-desync-split-pos=host+1",
            "--hostcase",
            "--methodeol",
        ),
        byedpi_args=("-Mh", "-s1", "-An"),
        tags=("http", "websocket", "cloudflare", "zero-overhead"),
    ),
    "flowseal_quic_v2_decoy": StrategySpec(
        id="flowseal_quic_v2_decoy",
        name="QUIC v2 镜像诱饵 + Fake Initial + 长度填充",
        origin="Flowseal 2.0",
        transport="udp",
        protocols=("quic",),
        summary="先发 5 个 QUIC 假包，再由自定义 Lua 插件伪造 1200B QUIC v2 Initial（镜像真实 DCID/SCID），并叠加 udplen +32B 破坏包长特征。仅适用于 L7 UDP-DPI 网络（无法绕过路由器 L4 UDP 丢弃）。",
        stealth_rating=4,
        needs_inbound=False,
        actions=(
            DesyncAction(
                "fake",
                {"blob": "fake_default_quic", "repeats": "5", "payload": "all"},
                payload="all",
                label="Fake QUIC Initial x5",
            ),
            DesyncAction(
                "forge_quic_v2_decoy",
                {},
                payload="quic_initial",
                label="Crafted 1200B QUIC v2 Decoy",
            ),
            DesyncAction(
                "udplen",
                {"increment": "32", "min": "1100", "max": "1350", "payload": "all"},
                payload="all",
                label="UDP Payload Length Pad (+32B)",
            ),
        ),
        winws1_args=(
            "--dpi-desync=fake,udplen",
            "--dpi-desync-any-protocol=1",
            "--dpi-desync-repeats=5",
            "--dpi-desync-udplen-increment=32",
        ),
        byedpi_args=(),
        tags=("udp", "quic", "hysteria2", "tuic", "l7-udp-only"),
    ),
}


def get_strategy(strategy_id: str) -> StrategySpec:
    if strategy_id not in STRATEGY_VAULT:
        raise KeyError(f"Unknown strategy_id: {strategy_id!r}")
    return STRATEGY_VAULT[strategy_id]


def list_strategies(transport: str | None = None) -> list[dict[str, Any]]:
    out = []
    for spec in STRATEGY_VAULT.values():
        if transport and spec.transport != transport:
            continue
        item = spec.to_dict()
        item["packet_flow"] = build_packet_flow(spec)
        out.append(item)
    return out


def _format_lua_desync(action: DesyncAction, strategy_num: int | None = None, ttl_override: int | None = None) -> str:
    parts = [action.func]
    params = dict(action.params)
    if ttl_override and "ip_ttl" in params:
        params["ip_ttl"] = str(ttl_override)
    for k, v in params.items():
        if v == "":
            parts.append(k)
        else:
            parts.append(f"{k}={v}")
    if strategy_num is not None:
        parts.append(f"strategy={strategy_num}")
    return "--lua-desync=" + ":".join(parts)


def _has_entries(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                return True
    except OSError:
        return False
    return False


def _merge_ports(port_specs: list[str]) -> str:
    tokens: list[str] = []
    seen: set[str] = set()
    for spec in port_specs:
        for raw in str(spec).split(","):
            tok = raw.strip()
            if tok and tok not in seen:
                seen.add(tok)
                tokens.append(tok)
    return ",".join(tokens)


def compile_winws2_args(
    cfg: dict[str, Any],
    root: Path,
    *,
    override_strategy_id: str | None = None,
    raw_filter: str | None = None,
    ttl_override: int | None = None,
    extra_target_ips: list[str] | None = None,
    allow_empty_sets: bool = False,
    require_auto_lua: bool = False,
) -> list[str]:
    """Compile Target Sets into a complete, valid zapret2 v1.0.9 winws2.exe argument list.

    Supports:
    - Multi-set named profiles (--name=...)
    - Reusable exclusion templates (--template / --import)
    - In-kernel Lua circular per-host auto-rotation (forge_circular)
    - Process-level filtering (--applist)
    - Isolated benchmark mode (--wf-raw-filter + high --wf-priority)
    - Full non-TLS / unknown protocol support (:payload=all)
    """
    paths_cfg = cfg["paths"]
    z2_lua = resolve_path(root, paths_cfg["winws2_lua_dir"])
    forge_lua = resolve_path(root, paths_cfg["forge_lua_dir"])
    exclude_ipset = resolve_path(root, paths_cfg["exclude_ipset"])
    applist_path = ensure_applist_file(cfg, root)

    active_sets = [s for s in cfg.get("sets", []) if s.get("enabled", True)]
    if not active_sets:
        raise ValueError("No enabled Target Sets in configuration.")

    tcp_ports: list[str] = []
    udp_ports: list[str] = []
    need_tcp_in = False
    need_udp_in = False
    use_circular_any = False

    auto_lua_exists = (z2_lua / "zapret-auto.lua").exists()
    allow_circular = (not require_auto_lua) or auto_lua_exists

    # First pass: determine global WinDivert filter requirements
    for s in active_sets:
        transport = s.get("transport", "tcp")
        ports = str(s.get("ports", "443")).strip()
        if transport == "tcp":
            tcp_ports.append(ports)
        else:
            udp_ports.append(ports)

        use_circ = (
            allow_circular
            and override_strategy_id is None
            and cfg.get("circular_enabled", True)
            and s.get("strategy_mode") == "circular"
            and len(s.get("circular_strategies") or cfg.get("circular", {}).get("strategies", [])) >= 2
        )
        if use_circ:
            use_circular_any = True
            if transport == "tcp":
                need_tcp_in = True
            else:
                need_udp_in = True
        else:
            sid = override_strategy_id or s.get("strategy_id") or cfg.get("active_strategy", "campus_syndata_badseq")
            spec = get_strategy(sid)
            if spec.needs_inbound and transport == "tcp":
                need_tcp_in = True

    args: list[str] = []
    wf_priority = int(cfg.get("wf_priority", 1500))
    if raw_filter:
        args.append(f"--wf-priority={max(wf_priority, 2000)}")
        args.append(f"--wf-raw-filter={raw_filter}")
    else:
        if wf_priority > 0:
            args.append(f"--wf-priority={wf_priority}")
        if tcp_ports:
            merged_tcp = _merge_ports(tcp_ports)
            args.append(f"--wf-tcp-out={merged_tcp}")
            if need_tcp_in:
                args.append(f"--wf-tcp-in={merged_tcp}")
        if udp_ports:
            merged_udp = _merge_ports(udp_ports)
            args.append(f"--wf-udp-out={merged_udp}")
            if need_udp_in:
                args.append(f"--wf-udp-in={merged_udp}")

    # Built-in Flowseal-style zero4 decoy blob
    args.append("--blob=zero4:0x00000000")

    # Lua module initialization in strict dependency order
    args.append(f"--lua-init=@{z2_lua / 'zapret-lib.lua'}")
    args.append(f"--lua-init=@{z2_lua / 'zapret-antidpi.lua'}")
    if use_circular_any:
        args.append(f"--lua-init=@{z2_lua / 'zapret-auto.lua'}")
    forge_allproto = forge_lua / "forge-allproto.lua"
    if forge_allproto.exists():
        args.append(f"--lua-init=@{forge_allproto}")
    forge_telemetry = forge_lua / "forge-telemetry.lua"
    if use_circular_any and forge_telemetry.exists():
        args.append(f"--lua-init=@{forge_telemetry}")

    # Reusable exclusion template (Flowseal 2.0 pattern)
    has_exclude_tpl = _has_entries(exclude_ipset)
    if has_exclude_tpl and not raw_filter:
        args.extend([
            "--template=forge_excl",
            f"--ipset-exclude={exclude_ipset}",
            "--new",
        ])

    # Second pass: compile each Target Set into a named profile
    circ_cfg = cfg.get("circular", {})
    compiled_profiles = 0
    for s in active_sets:
        transport = s.get("transport", "tcp")
        ports = str(s.get("ports", "443")).strip()
        ipset_raw = str(s.get("ipset_file", "")).strip()
        hostlist_raw = str(s.get("hostlist_file", "")).strip()
        ipset_path = resolve_path(root, ipset_raw) if ipset_raw else None
        hostlist_path = resolve_path(root, hostlist_raw) if hostlist_raw else None

        has_target_filter = bool(extra_target_ips) or bool(raw_filter)
        if ipset_path and _has_entries(ipset_path):
            has_target_filter = True
        if hostlist_path and _has_entries(hostlist_path):
            has_target_filter = True

        # Skip empty IPSet sets unless explicitly allowed (prevents catch-all leakage)
        if not has_target_filter and not allow_empty_sets:
            continue

        if compiled_profiles > 0:
            args.append("--new")
        compiled_profiles += 1

        args.append(f"--name={s['id']}")
        if has_exclude_tpl and not raw_filter:
            args.append("--import=forge_excl")

        if transport == "tcp":
            args.append(f"--filter-tcp={ports}")
        else:
            args.append(f"--filter-udp={ports}")

        if extra_target_ips:
            for ip in extra_target_ips:
                args.append(f"--ipset-ip={ip}")
        else:
            if ipset_path and _has_entries(ipset_path):
                args.append(f"--ipset={ipset_path}")
            if hostlist_path and _has_entries(hostlist_path):
                args.append(f"--hostlist={hostlist_path}")

        if applist_path and s.get("use_applist", False):
            args.append(f"--applist={applist_path}")

        out_range = str(s.get("out_range", "-d10" if transport == "tcp" else "-n4")).strip()
        if out_range:
            args.append(f"--out-range={out_range}")

        use_circ = (
            allow_circular
            and override_strategy_id is None
            and cfg.get("circular_enabled", True)
            and s.get("strategy_mode") == "circular"
        )
        chain_ids = s.get("circular_strategies") or circ_cfg.get("strategies", [])
        chain_ids = [sid for sid in chain_ids if sid in STRATEGY_VAULT and STRATEGY_VAULT[sid].transport == transport]

        if use_circ and len(chain_ids) >= 2:
            proto = s.get("protocol", "tls")
            if transport == "tcp":
                args.append(f"--in-range=-s{int(circ_cfg.get('maxseq', 32768)) + 1460}")
            if proto in {"unknown", "mixed", "quic"}:
                args.append("--payload=all")
            circ_fn = "forge_circular" if forge_telemetry.exists() else "circular"
            c_parts = [
                circ_fn,
                f"fails={int(circ_cfg.get('fails', 2))}",
                f"time={int(circ_cfg.get('time', 60))}",
                f"retrans={int(circ_cfg.get('retrans', 2))}",
                f"inseq={int(circ_cfg.get('inseq', 4096))}",
                f"maxseq={int(circ_cfg.get('maxseq', 32768))}",
            ]
            if circ_cfg.get("reset", True):
                c_parts.append("reset")
            args.append("--lua-desync=" + ":".join(c_parts))

            for idx, sid in enumerate(chain_ids, start=1):
                spec = get_strategy(sid)
                for action in spec.actions:
                    if proto in {"unknown", "mixed"} and action.func not in {"syndata", "wssize_fixer", "oob"}:
                        patched_params = dict(action.params)
                        patched_params.setdefault("payload", "all")
                        action = DesyncAction(action.func, patched_params, action.payload, action.label)
                    args.append(_format_lua_desync(action, strategy_num=idx, ttl_override=ttl_override))
        else:
            sid = override_strategy_id or s.get("strategy_id") or cfg.get("active_strategy", "campus_syndata_badseq")
            spec = get_strategy(sid)
            if spec.needs_inbound and transport == "tcp":
                args.append("--in-range=-d4")
            proto = s.get("protocol", "tls")
            if proto == "tls":
                args.append("--payload=tls_client_hello")
            elif proto == "http":
                args.append("--payload=http_req")
            elif proto == "quic":
                args.append("--payload=all")
            elif proto in {"unknown", "mixed"}:
                args.append("--payload=all")

            for action in spec.actions:
                # Ensure non-TLS / mixed sets always pass :payload=all to Lua payload_check()
                if proto in {"unknown", "mixed"} and action.func not in {"syndata", "wssize_fixer", "oob"}:
                    patched_params = dict(action.params)
                    patched_params.setdefault("payload", "all")
                    patched = DesyncAction(action.func, patched_params, action.payload, action.label)
                    args.append(_format_lua_desync(patched, ttl_override=ttl_override))
                else:
                    args.append(_format_lua_desync(action, ttl_override=ttl_override))

    if compiled_profiles == 0:
        raise ValueError("All enabled Target Sets have empty IPSets/Hostlists (pass allow_empty_sets=True for dry-run).")

    return args


def compile_winws1_args(
    cfg: dict[str, Any],
    root: Path,
    *,
    strategy_id: str | None = None,
    allow_empty_sets: bool = False,
) -> list[str]:
    """Compile legacy zapret v72.13 (winws.exe) fallback arguments."""
    active_sets = [s for s in cfg.get("sets", []) if s.get("enabled", True)]
    tcp_ports = [str(s.get("ports", "443")) for s in active_sets if s.get("transport", "tcp") == "tcp"]
    udp_ports = [str(s.get("ports", "443")) for s in active_sets if s.get("transport") == "udp"]

    args: list[str] = []
    if tcp_ports:
        args.append(f"--wf-tcp={_merge_ports(tcp_ports)}")
    if udp_ports:
        args.append(f"--wf-udp={_merge_ports(udp_ports)}")

    compiled = 0
    for s in active_sets:
        transport = s.get("transport", "tcp")
        ipset_raw = str(s.get("ipset_file", "")).strip()
        ipset_path = resolve_path(root, ipset_raw) if ipset_raw else None
        if not allow_empty_sets and not (ipset_path and _has_entries(ipset_path)):
            continue
        if compiled > 0:
            args.append("--new")
        compiled += 1

        sid = strategy_id or s.get("strategy_id") or cfg.get("active_strategy", "campus_syndata_badseq")
        spec = get_strategy(sid)
        if transport == "tcp":
            args.append(f"--filter-tcp={s.get('ports', '443')}")
        else:
            args.append(f"--filter-udp={s.get('ports', '443')}")
        if ipset_path and _has_entries(ipset_path):
            args.append(f"--ipset={ipset_path}")
        args.extend(spec.winws1_args)
        if s.get("protocol") in {"unknown", "mixed", "quic"} and "--dpi-desync-any-protocol=1" not in spec.winws1_args:
            args.append("--dpi-desync-any-protocol=1")

    if compiled == 0:
        raise ValueError("No non-empty sets to compile for winws v1 fallback.")
    return args


def compile_byedpi_args(
    cfg: dict[str, Any],
    *,
    strategy_id: str | None = None,
    conn_ip: str | None = None,
) -> list[str]:
    """Compile ByeDPI (ciadpi.exe) orthogonal L7 user-space SOCKS5 arguments."""
    bcfg = cfg.get("byedpi", {})
    args = [
        "--ip",
        str(bcfg.get("listen_host", "127.0.0.1")),
        "--port",
        str(int(bcfg.get("listen_port", 13100))),
    ]
    if conn_ip:
        args.extend(["--conn-ip", conn_ip])
    if bcfg.get("tls_only", False):
        args.extend(["-K", "tls"])
    if strategy_id and strategy_id in STRATEGY_VAULT and STRATEGY_VAULT[strategy_id].byedpi_args:
        args.extend(STRATEGY_VAULT[strategy_id].byedpi_args)
    else:
        args.extend([str(x) for x in bcfg.get("extra_args", ["-o1", "-s1", "-f-1", "-r1+s", "-An"])])
    return args


def compile_spoofdpi_args(cfg: dict[str, Any]) -> list[str]:
    """Compile optional SpoofDPI (v1.8.2) proxy arguments."""
    scfg = cfg.get("spoofdpi", {})
    args = [
        "--addr",
        str(scfg.get("listen_host", "127.0.0.1")),
        "--port",
        str(int(scfg.get("listen_port", 1089))),
        "--window-size",
        str(int(scfg.get("chunk_size", 1))),
    ]
    args.extend([str(x) for x in scfg.get("extra_args", [])])
    return args


def build_packet_flow(spec: StrategySpec) -> dict[str, Any]:
    """Generate deterministic Packet Flow Visualizer IR (inspired by DanielLavrushin/b4 Drawing).

    Returns ordered wire packets with kind (syn/fake/real/oob/quic), fooling badges,
    whether DPI parses them vs whether the destination server accepts them!
    """
    packets: list[dict[str, Any]] = []
    t_ms = 0

    if spec.transport == "tcp":
        has_syndata = any(a.func == "syndata" for a in spec.actions)
        has_wssize = any(a.func == "wssize_fixer" for a in spec.actions)
        packets.append(
            {
                "seq": len(packets) + 1,
                "t_ms": t_ms,
                "kind": "syn",
                "flags": "SYN + DATA" if has_syndata else "SYN",
                "label": "SYN + Decoy Payload" if has_syndata else "TCP SYN",
                "detail": "Win=1:6 (Shrink)" if has_wssize else ("Injects decoy before ClientHello" if has_syndata else "Standard 3-way handshake"),
                "fooling": ["syndata"] if has_syndata else (["wssize=1:6"] if has_wssize else []),
                "dpi_sees": "Confused state / Decoy" if has_syndata else "Session start",
                "server_sees": "Ignores SYN payload (RFC)" if has_syndata else "SYN-ACK",
                "dropped_before_server": False,
            }
        )
        t_ms += 1

    for action in spec.actions:
        if action.func == "syndata":
            continue
        p = action.params
        fooling: list[str] = []
        if "badsum" in p:
            fooling.append("badsum")
        if "tcp_seq" in p:
            fooling.append(f"seq{p['tcp_seq']}")
        if "tcp_ack" in p:
            fooling.append(f"ack{p['tcp_ack']}")
        if "tcp_ts" in p:
            fooling.append(f"ts{p['tcp_ts']}")
        if "ip_ttl" in p:
            fooling.append(f"TTL={p['ip_ttl']}")
        if "ip_id" in p:
            fooling.append(f"ip_id={p['ip_id']}")
        if "tls_mod" in p:
            fooling.append(f"tls_mod:{p['tls_mod']}")
        if p.get("payload") == "all" or action.payload == "all":
            fooling.append("payload=all")

        if action.func == "tls_client_hello_clone":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "meta",
                    "flags": "LUA",
                    "label": "Clone Real ClientHello",
                    "detail": f"Keep real JA3, swap SNI -> {p.get('sni_first', 'decoy')}",
                    "fooling": ["ja3-clone"],
                    "dpi_sees": "Not on wire (in-memory)",
                    "server_sees": "Not on wire",
                    "dropped_before_server": False,
                }
            )
            continue

        if action.func == "fake":
            rep = p.get("repeats", "1")
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "fake",
                    "flags": "UDP" if spec.transport == "udp" else "PSH,ACK",
                    "label": f"FAKE {p.get('blob', 'decoy')} x{rep}",
                    "detail": action.label or "Injected decoy packet",
                    "fooling": fooling,
                    "dpi_sees": "Parses fake SNI/header (POISONED)",
                    "server_sees": "Drops invalid packet" if fooling else "Ignores decoy",
                    "dropped_before_server": True,
                }
            )
            t_ms += 1
        elif action.func in {"multisplit", "multidisorder"}:
            ordered = action.func == "multisplit"
            split_pos = p.get("pos", "1,midsld")
            parts = ["Part 1 (Head)", "Part 2 (Mid-SNI)", "Part 3 (Tail)"]
            if not ordered:
                parts = list(reversed(parts))
            for idx, part_name in enumerate(parts):
                extra = []
                if idx == 0 and p.get("seqovl"):
                    extra.append(f"seqovl={p['seqovl']}")
                if not ordered:
                    extra.append("reverse-order")
                if p.get("payload") == "all":
                    extra.append("payload=all")
                packets.append(
                    {
                        "seq": len(packets) + 1,
                        "t_ms": t_ms,
                        "kind": "real",
                        "flags": "PSH,ACK",
                        "label": f"REAL {part_name}",
                        "detail": f"Split @ {split_pos}",
                        "fooling": extra,
                        "dpi_sees": "Fragmented / out-of-order (BLIND)",
                        "server_sees": "Reassembles full TCP stream cleanly",
                        "dropped_before_server": False,
                    }
                )
                t_ms += 1
        elif action.func in {"fakedsplit", "fakeddisorder", "hostfakesplit"}:
            is_host = action.func == "hostfakesplit"
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "fake",
                    "flags": "PSH,ACK",
                    "label": f"FAKE {'Host (' + p.get('host', 'decoy') + ')' if is_host else 'Split Pre-Decoy'}",
                    "detail": "Interleaved before real segment",
                    "fooling": fooling,
                    "dpi_sees": "Reads fake domain/bytes (POISONED)",
                    "server_sees": "Discards fooled fake",
                    "dropped_before_server": True,
                }
            )
            t_ms += 1
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "real",
                    "flags": "PSH,ACK",
                    "label": "REAL SNI Part A + Part B",
                    "detail": f"Mid-host split @ {p.get('midhost') or p.get('pos', 'midsld')}",
                    "fooling": ["payload=all"] if p.get("payload") == "all" else [],
                    "dpi_sees": "Overwritten by surrounding fakes",
                    "server_sees": "Reassembles intact payload",
                    "dropped_before_server": False,
                }
            )
            t_ms += 1
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "fake",
                    "flags": "PSH,ACK",
                    "label": "FAKE Post-Overwrite Decoy",
                    "detail": "Overwrites DPI reassembly buffer",
                    "fooling": fooling,
                    "dpi_sees": "Corrupted buffer",
                    "server_sees": "Discards fooled fake",
                    "dropped_before_server": True,
                }
            )
            t_ms += 1
        elif action.func == "oob":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "oob",
                    "flags": "PSH,ACK,URG",
                    "label": f"REAL + 1B OOB ('{p.get('char', 'a')}') @ {p.get('urp', 'midsld')}",
                    "detail": "Urgent Pointer hides 1 junk byte inside SNI",
                    "fooling": ["TH_URG", f"urp={p.get('urp', 'midsld')}"],
                    "dpi_sees": "Corrupted SNI string",
                    "server_sees": "TCP stack strips URG byte -> clean SNI",
                    "dropped_before_server": False,
                }
            )
            t_ms += 1
        elif action.func == "wssize_fixer":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "meta",
                    "flags": "ACK (WIN)",
                    "label": f"WSSize {p.get('wsize', '1')}:{p.get('scale', '6')} -> Restore @ {p.get('cutoff', 'd2')}",
                    "detail": "Forces ServerHello fragmentation then restores full speed",
                    "fooling": ["wssize_fixer"],
                    "dpi_sees": "ServerHello split into tiny chunks",
                    "server_sees": "Full throughput restored after handshake",
                    "dropped_before_server": False,
                }
            )
            t_ms += 1
        elif action.func == "http_methodeol":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "real",
                    "flags": "PSH,ACK",
                    "label": "CRLF + HTTP Request",
                    "detail": "Prepends \\r\\n before GET/POST (RFC 9112 tolerant)",
                    "fooling": ["http_methodeol"],
                    "dpi_sees": "HTTP parser desynced",
                    "server_sees": "Ignores leading CRLF -> HTTP 101/200",
                    "dropped_before_server": False,
                }
            )
            t_ms += 1
        elif action.func == "forge_quic_v2_decoy":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "fake",
                    "flags": "UDP QUICv2",
                    "label": "Crafted 1200B QUIC v2 Decoy",
                    "detail": "Mirrors real DCID/SCID with 0x6b3343cf long header",
                    "fooling": ["quic-v2-decoy"],
                    "dpi_sees": "Desynced QUIC Initial parser",
                    "server_sees": "Ignores version mismatch, completes real v1",
                    "dropped_before_server": True,
                }
            )
            t_ms += 1
        elif action.func == "udplen":
            packets.append(
                {
                    "seq": len(packets) + 1,
                    "t_ms": t_ms,
                    "kind": "real",
                    "flags": "UDP PAD",
                    "label": f"REAL UDP +{p.get('increment', '32')}B",
                    "detail": "Defeats packet-length heuristics",
                    "fooling": [f"udplen+{p.get('increment', '32')}"],
                    "dpi_sees": "Non-matching packet size",
                    "server_sees": "Valid UDP datagram",
                    "dropped_before_server": False,
                }
            )
            t_ms += 1

    return {
        "strategy_id": spec.id,
        "transport": spec.transport,
        "protocols": list(spec.protocols),
        "packet_count": len(packets),
        "packets": packets,
    }
