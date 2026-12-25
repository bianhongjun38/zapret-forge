"""6-Dimensional Network Boundary & Middlebox TTL Hop Prober.

Inspired by xvzc/spoofdpi `measure` and dpibreak `HopTab`, engineered for campus & ISP networks.
Runs in ~3 seconds completely from the physical NIC (skipping Clash/Mihomo TUN) without admin rights:
  1. TCP-443 TLS (clean domestic vs overseas SNI/DPI check)
  2. TCP-80/8880 Plain HTTP (DPI hijack / RST check)
  3. TCP Non-TLS / Raw Binary reachability
  4. UDP Boundary Matrix (Domestic UDP/53 vs Domestic UDP/443 vs Overseas UDP/53 & UDP/443 QUIC)
     -> Precisely classifies: UDP_OPEN | L7_UDP_DPI | L4_UDP_DROP
  5. ICMP Echo Overseas -> Classifies ICMP_OPEN | L4_ICMP_DROP (checks if udp2icmp is viable!)
  6. TTL Hop Distance Estimator -> Measures minimal IP_TTL to reach destination/middlebox
     and recommends safe `ip_ttl` for low-TTL fake injection!
"""

from __future__ import annotations

import concurrent.futures
import datetime
import re
import socket
import struct
import subprocess
import time
from typing import Any

from .probes import detect_physical_source_ip, probe_http, probe_tcp_raw, probe_tls


def _dns_query_packet(domain: str = "www.baidu.com") -> bytes:
    txid = b"\xab\xcd"
    flags = b"\x01\x00"  # standard query, RD=1
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    qtype_class = struct.pack("!HH", 1, 1)  # A, IN
    return txid + flags + counts + qname + qtype_class


def _quic_initial_probe() -> bytes:
    """Minimal 1200-byte RFC 9000 QUIC v1 Initial datagram to test UDP/443 pass-through."""
    # Long header (0xc3), Version 1 (0x00000001), DCID len 8, SCID len 0, token len 0
    hdr = b"\xc3\x00\x00\x00\x01\x08\x11\x22\x33\x44\x55\x66\x77\x88\x00\x00\x40\x10"
    return hdr + (b"\x00" * (1200 - len(hdr)))


def _probe_udp(
    host: str,
    port: int,
    payload: bytes,
    *,
    src_ip: str | None = None,
    timeout: float = 1.6,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        if src_ip:
            try:
                sock.bind((src_ip, 0))
            except OSError:
                pass
        sock.sendto(payload, (host, port))
        data, _ = sock.recvfrom(2048)
        return {
            "ok": True,
            "host": host,
            "port": port,
            "bytes": len(data),
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": "",
        }
    except Exception as exc:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "bytes": 0,
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": type(exc).__name__,
        }
    finally:
        sock.close()


def _probe_icmp_ping(host: str, src_ip: str | None = None) -> dict[str, Any]:
    """Use Windows native ping bound to physical source IP (-S) so no raw-socket admin needed."""
    cmd = ["ping", "-n", "2", "-w", "1200"]
    if src_ip:
        cmd.extend(["-S", src_ip])
    cmd.append(host)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4.5, check=False)
        out = res.stdout or ""
        ok = ("TTL=" in out) or ("ttl=" in out)
        rtts = [int(m) for m in re.findall(r"[=<](\d+)ms", out)]
        ttls = [int(m) for m in re.findall(r"TTL=(\d+)", out, re.IGNORECASE)]
        return {
            "ok": ok,
            "host": host,
            "rtt_ms": min(rtts) if rtts else None,
            "reply_ttl": ttls[0] if ttls else None,
        }
    except Exception as exc:
        return {"ok": False, "host": host, "rtt_ms": None, "reply_ttl": None, "error": str(exc)}


def _estimate_tcp_hops(
    host: str,
    port: int,
    *,
    src_ip: str | None = None,
    max_ttl: int = 32,
) -> dict[str, Any]:
    """Binary/step IP_TTL probe on TCP connect to estimate path hop count without raw sockets.

    A TCP SYN sent with IP_TTL=k will time out or return EHOSTUNREACH when k < hops_to_server,
    and succeed once k >= hops_to_server. This safely bounds fake-packet TTL!
    """
    low_ok: int | None = None
    # Probe coarse ladder covering domestic (4-14) & overseas (12-28) paths, then refine down
    ladder = [2, 4, 6, 9, 13, 18, 24, max_ttl]
    for ttl in ladder:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.9)
        try:
            if src_ip:
                try:
                    sock.bind((src_ip, 0))
                except OSError:
                    pass
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            sock.connect((host, port))
            low_ok = ttl
            sock.close()
            break
        except OSError:
            sock.close()
            continue

    if low_ok is not None and low_ok > 2:
        for ttl in range(low_ok - 1, max(1, low_ok - 3), -1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.9)
            try:
                if src_ip:
                    try:
                        sock.bind((src_ip, 0))
                    except OSError:
                        pass
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                sock.connect((host, port))
                low_ok = ttl
                sock.close()
            except OSError:
                sock.close()
                break

    # Safe low-TTL for DPI fake: typically 2..min(5, server_hops - 2)
    recommended_fake_ttl = 3
    if low_ok is not None:
        if low_ok <= 4:
            recommended_fake_ttl = 2
        else:
            recommended_fake_ttl = max(2, min(5, low_ok - 2))

    return {
        "target": f"{host}:{port}",
        "min_working_ttl": low_ok,
        "recommended_fake_ttl": recommended_fake_ttl,
    }


def run_boundary_probe(
    *,
    overseas_tls_host: str = "1.1.1.1",
    overseas_tls_port: int = 443,
    overseas_tls_sni: str = "cloudflare.com",
    overseas_http_host: str = "104.17.21.238",
    overseas_http_port: int = 80,
    custom_tcp_target: tuple[str, int] | None = None,
) -> dict[str, Any]:
    """Execute full 6-dimensional Network Boundary & Middlebox Hop sweep."""
    t0 = time.perf_counter()
    src_ip = detect_physical_source_ip()
    dns_pkt = _dns_query_packet("www.baidu.com")
    quic_pkt = _quic_initial_probe()

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        fut_dom_tls = ex.submit(probe_tls, "223.5.5.5", 443, sni="dns.alidns.com", timeout=3.0, src_ip=src_ip)
        fut_ovs_tls = ex.submit(
            probe_tls,
            overseas_tls_host,
            overseas_tls_port,
            sni=overseas_tls_sni,
            timeout=3.5,
            src_ip=src_ip,
        )
        fut_ovs_http = ex.submit(
            probe_http,
            overseas_http_host,
            overseas_http_port,
            http_host="example.com",
            timeout=3.5,
            src_ip=src_ip,
        )
        fut_dom_udp53 = ex.submit(_probe_udp, "223.5.5.5", 53, dns_pkt, src_ip=src_ip)
        fut_dom_udp443 = ex.submit(_probe_udp, "223.5.5.5", 443, quic_pkt, src_ip=src_ip)
        fut_ovs_udp53 = ex.submit(_probe_udp, "1.1.1.1", 53, dns_pkt, src_ip=src_ip)
        fut_ovs_udp443 = ex.submit(_probe_udp, "1.1.1.1", 443, quic_pkt, src_ip=src_ip)
        fut_dom_icmp = ex.submit(_probe_icmp_ping, "223.5.5.5", src_ip)
        fut_ovs_icmp = ex.submit(_probe_icmp_ping, "1.1.1.1", src_ip)
        fut_hops = ex.submit(_estimate_tcp_hops, overseas_tls_host, overseas_tls_port, src_ip=src_ip)
        fut_custom_tcp = (
            ex.submit(probe_tcp_raw, custom_tcp_target[0], custom_tcp_target[1], src_ip=src_ip)
            if custom_tcp_target
            else None
        )

        dom_tls = fut_dom_tls.result()
        ovs_tls = fut_ovs_tls.result()
        ovs_http = fut_ovs_http.result()
        dom_udp53 = fut_dom_udp53.result()
        dom_udp443 = fut_dom_udp443.result()
        ovs_udp53 = fut_ovs_udp53.result()
        ovs_udp443 = fut_ovs_udp443.result()
        dom_icmp = fut_dom_icmp.result()
        ovs_icmp = fut_ovs_icmp.result()
        hops = fut_hops.result()
        custom_tcp = fut_custom_tcp.result() if fut_custom_tcp else None

    # Classify UDP boundary honestly
    if ovs_udp443["ok"]:
        udp_class = "UDP_OPEN"
        udp_verdict = "海外 UDP/443 QUIC 直连畅通，可直接运行 Hysteria2 / TUIC / QUIC。"
    elif dom_udp53["ok"] and not dom_udp443["ok"] and not ovs_udp53["ok"]:
        udp_class = "L4_UDP_DROP"
        udp_verdict = (
            "检测到硬性 L4 UDP 防火墙丢弃（仅国内 UDP/53 放行，连国内 223.5.5.5:443 与海外 UDP/53 均超时）。"
            "本地 DPI 工具无法绕过路由器 L4 ACL：请使用 TCP 协议或通过支持 UDP 的 TCP 节点做 dialer-proxy 链式转发。"
        )
    elif ovs_udp53["ok"] and not ovs_udp443["ok"]:
        udp_class = "L7_UDP_DPI"
        udp_verdict = (
            "海外 UDP 基础通道可达但 UDP/443 QUIC 被拦截（疑似 L7 UDP-DPI）。"
            "建议启用 zapret-forge 的 `udp-quic` 分组（flowseal_quic_v2_decoy + udplen）进行绕过。"
        )
    else:
        udp_class = "UDP_RESTRICTED"
        udp_verdict = "UDP 通道受限（部分丢弃或无应答），建议优先使用 TCP 协议并按需实测 UDP 策略。"

    # Classify ICMP boundary (determines udp2icmp viability)
    if ovs_icmp["ok"]:
        icmp_class = "ICMP_OPEN"
        icmp_verdict = "海外 ICMP Echo 畅通：若海外 UDP 受限，可考虑自建 VPS 双端启用 zapret-obfs.lua `udp2icmp` 隧道。"
    else:
        icmp_class = "L4_ICMP_DROP"
        icmp_verdict = "海外 ICMP Echo 被 L4 丢弃：`udp2icmp` 隧道当前网络不可用，保持纯 TCP 策略链为最优解。"

    # Overall recommendations
    recommendations: list[str] = []
    if udp_class == "L4_UDP_DROP":
        recommendations.append("关闭 udp-quic 分组避免无效抓包；所有代理节点走 TCP (AnyTLS / VLESS / SS / Mieru-TCP / CF-WS)。")
    elif udp_class == "L7_UDP_DPI":
        recommendations.append("开启 udp-quic 分组并启用 flowseal_quic_v2_decoy 绕过 L7 QUIC 拦截。")
    if not ovs_tls["ok"]:
        recommendations.append("海外直连 TLS 被重置/阻断，推荐开启 winws2 内核级 circular 4 策略自动轮换。")
    else:
        recommendations.append("当前基础 TLS 可达（可能已被现有 winws2 护航或位于宽松网络），建议跑 Smart Blockcheck 验证非 TLS 与高敏域名。")
    if hops.get("recommended_fake_ttl"):
        recommendations.append(
            f"路径跳数估算最小可达 TTL={hops.get('min_working_ttl')}，低 TTL 诱饵安全推荐值 ip_ttl={hops['recommended_fake_ttl']}。"
        )

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "physical_source_ip": src_ip,
        "summary": {
            "udp_class": udp_class,
            "udp_verdict": udp_verdict,
            "icmp_class": icmp_class,
            "icmp_verdict": icmp_verdict,
            "recommended_fake_ttl": hops["recommended_fake_ttl"],
            "min_working_ttl": hops["min_working_ttl"],
            "tcp_tls_direct_ok": ovs_tls["ok"],
            "tcp_http_direct_ok": ovs_http["ok"],
        },
        "probes": {
            "domestic_tls": dom_tls,
            "overseas_tls": ovs_tls,
            "overseas_http": ovs_http,
            "custom_tcp": custom_tcp,
            "domestic_udp53": dom_udp53,
            "domestic_udp443_quic": dom_udp443,
            "overseas_udp53": ovs_udp53,
            "overseas_udp443_quic": ovs_udp443,
            "domestic_icmp": dom_icmp,
            "overseas_icmp": ovs_icmp,
            "ttl_hops": hops,
        },
        "recommendations": recommendations,
    }
