//! 6-Dimensional Network Boundary & Middlebox IP_TTL Hop Prober (physical NIC bound).

use crate::probes::{detect_physical_source_ip, probe_http, probe_tcp_raw, probe_tls, round1};
use chrono::Local;
use regex::Regex;
use serde_json::{json, Value};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn dns_query_packet(domain: &str) -> Vec<u8> {
    let mut out = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for part in domain.split('.') {
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    out
}

fn quic_initial_probe() -> Vec<u8> {
    let mut pkt = vec![
        0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x40, 0x10,
    ];
    pkt.resize(1200, 0u8);
    pkt
}

fn probe_udp_sync(host: &str, port: u16, payload: &[u8], src_ip: Option<&str>) -> Value {
    let t0 = Instant::now();
    let bind_addr = src_ip.map(|ip| format!("{ip}:0")).unwrap_or_else(|| "0.0.0.0:0".to_string());
    let sock = match UdpSocket::bind(&bind_addr).or_else(|_| UdpSocket::bind("0.0.0.0:0")) {
        Ok(s) => s,
        Err(e) => {
            return json!({"ok": false, "host": host, "port": port, "bytes": 0, "rtt_ms": 0.0, "error": e.to_string()});
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1600)));
    if let Err(e) = sock.send_to(payload, (host, port)) {
        return json!({"ok": false, "host": host, "port": port, "bytes": 0, "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0), "error": e.to_string()});
    }
    let mut buf = [0u8; 2048];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => json!({"ok": true, "host": host, "port": port, "bytes": n, "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0), "error": ""}),
        Err(e) => json!({"ok": false, "host": host, "port": port, "bytes": 0, "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0), "error": format!("{:?}", e.kind())}),
    }
}

fn probe_icmp_ping_sync(host: &str, src_ip: Option<&str>) -> Value {
    let mut cmd = Command::new("ping");
    #[cfg(windows)]
    {
        cmd.args(["-n", "2", "-w", "1200"]);
        if let Some(ip) = src_ip {
            cmd.args(["-S", ip]);
        }
        cmd.arg(host);
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = src_ip;
        cmd.args(["-c", "2", "-W", "2", host]);
    }
    match cmd.output() {
        Ok(out) => {
            let txt = String::from_utf8_lossy(&out.stdout);
            let ok = txt.contains("TTL=") || txt.contains("ttl=");
            let rtt_re = Regex::new(r"[=<](\d+)ms").unwrap();
            let ttl_re = Regex::new(r"(?i)TTL=(\d+)").unwrap();
            let rtt_ms = rtt_re
                .captures_iter(&txt)
                .filter_map(|c| c[1].parse::<u32>().ok())
                .min();
            let reply_ttl = ttl_re.captures(&txt).and_then(|c| c[1].parse::<u32>().ok());
            json!({"ok": ok, "host": host, "rtt_ms": rtt_ms, "reply_ttl": reply_ttl})
        }
        Err(e) => json!({"ok": false, "host": host, "rtt_ms": Value::Null, "reply_ttl": Value::Null, "error": e.to_string()}),
    }
}

fn estimate_tcp_hops_sync(host: &str, port: u16, src_ip: Option<&str>) -> Value {
    let Ok(target_ip) = host.parse::<Ipv4Addr>() else {
        return json!({"target": format!("{host}:{port}"), "min_working_ttl": Value::Null, "recommended_fake_ttl": 3});
    };
    let src_v4 = src_ip.and_then(|s| s.parse::<Ipv4Addr>().ok());
    let try_ttl = |ttl: u32| -> bool {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else { return false };
        if let Some(local) = src_v4 {
            let _ = sock.bind(&SockAddr::from(SocketAddrV4::new(local, 0)));
        }
        if sock.set_ttl(ttl).is_err() {
            return false;
        }
        sock.connect_timeout(&SockAddr::from(SocketAddrV4::new(target_ip, port)), Duration::from_millis(900))
            .is_ok()
    };

    let mut low_ok: Option<u32> = None;
    for ttl in [2, 4, 6, 9, 13, 18, 24, 32] {
        if try_ttl(ttl) {
            low_ok = Some(ttl);
            break;
        }
    }
    if let Some(mut cur) = low_ok {
        let floor = cur.saturating_sub(3).max(1);
        for ttl in (floor..cur).rev() {
            if try_ttl(ttl) {
                cur = ttl;
            } else {
                break;
            }
        }
        low_ok = Some(cur);
    }

    let rec_ttl = match low_ok {
        Some(h) if h <= 4 => 2,
        Some(h) => h.saturating_sub(2).clamp(2, 5),
        None => 3,
    };
    json!({
        "target": format!("{host}:{port}"),
        "min_working_ttl": low_ok,
        "recommended_fake_ttl": rec_ttl,
    })
}

pub async fn run_boundary_probe(
    overseas_tls_host: &str,
    overseas_tls_port: u16,
    overseas_tls_sni: &str,
    custom_tcp_target: Option<(String, u16)>,
) -> Value {
    let t0 = Instant::now();
    let src_ip = detect_physical_source_ip();
    let src_opt = src_ip.clone();
    let dns_pkt = dns_query_packet("www.baidu.com");
    let quic_pkt = quic_initial_probe();

    let h_tls = overseas_tls_host.to_string();
    let sni_tls = overseas_tls_sni.to_string();
    let f_dom_tls = probe_tls("223.5.5.5", 443, "dns.alidns.com", "", Duration::from_secs(3), src_ip.as_deref());
    let f_ovs_tls = probe_tls(&h_tls, overseas_tls_port, &sni_tls, "", Duration::from_millis(3500), src_ip.as_deref());
    let f_ovs_http = probe_http("104.17.21.238", 80, "example.com", "/", false, false, Duration::from_millis(3500), src_ip.as_deref());

    let (d_u53_s, d_u443_s, o_u53_s, o_u443_s) = (src_opt.clone(), src_opt.clone(), src_opt.clone(), src_opt.clone());
    let (p1, p2, p3, p4) = (dns_pkt.clone(), quic_pkt.clone(), dns_pkt, quic_pkt);
    let f_dom_u53 = tokio::task::spawn_blocking(move || probe_udp_sync("223.5.5.5", 53, &p1, d_u53_s.as_deref()));
    let f_dom_u443 = tokio::task::spawn_blocking(move || probe_udp_sync("223.5.5.5", 443, &p2, d_u443_s.as_deref()));
    let f_ovs_u53 = tokio::task::spawn_blocking(move || probe_udp_sync("1.1.1.1", 53, &p3, o_u53_s.as_deref()));
    let f_ovs_u443 = tokio::task::spawn_blocking(move || probe_udp_sync("1.1.1.1", 443, &p4, o_u443_s.as_deref()));

    let (i1, i2, h_src, h_host) = (src_opt.clone(), src_opt.clone(), src_opt, h_tls.clone());
    let f_dom_icmp = tokio::task::spawn_blocking(move || probe_icmp_ping_sync("223.5.5.5", i1.as_deref()));
    let f_ovs_icmp = tokio::task::spawn_blocking(move || probe_icmp_ping_sync("1.1.1.1", i2.as_deref()));
    let f_hops = tokio::task::spawn_blocking(move || estimate_tcp_hops_sync(&h_host, overseas_tls_port, h_src.as_deref()));

    let (dom_tls, ovs_tls, ovs_http, dom_u53, dom_u443, ovs_u53, ovs_u443, dom_icmp, ovs_icmp, hops) = tokio::join!(
        f_dom_tls, f_ovs_tls, f_ovs_http, f_dom_u53, f_dom_u443, f_ovs_u53, f_ovs_u443, f_dom_icmp, f_ovs_icmp, f_hops
    );
    let dom_u53 = dom_u53.unwrap_or_else(|_| json!({"ok": false}));
    let dom_u443 = dom_u443.unwrap_or_else(|_| json!({"ok": false}));
    let ovs_u53 = ovs_u53.unwrap_or_else(|_| json!({"ok": false}));
    let ovs_u443 = ovs_u443.unwrap_or_else(|_| json!({"ok": false}));
    let dom_icmp = dom_icmp.unwrap_or_else(|_| json!({"ok": false}));
    let ovs_icmp = ovs_icmp.unwrap_or_else(|_| json!({"ok": false}));
    let hops = hops.unwrap_or_else(|_| json!({"min_working_ttl": Value::Null, "recommended_fake_ttl": 3}));

    let custom_tcp = match custom_tcp_target {
        Some((ch, cp)) => probe_tcp_raw(&ch, cp, Duration::from_millis(3500), src_ip.as_deref()).await,
        None => Value::Null,
    };

    let (udp_class, udp_verdict) = if ovs_u443["ok"] == true {
        ("UDP_OPEN", "海外 UDP/443 QUIC 直连畅通，可直接运行 Hysteria2 / TUIC / QUIC。")
    } else if dom_u53["ok"] == true && dom_u443["ok"] != true && ovs_u53["ok"] != true {
        (
            "L4_UDP_DROP",
            "检测到硬性 L4 UDP 防火墙丢弃（仅国内 UDP/53 放行，连国内 223.5.5.5:443 与海外 UDP/53 均超时）。本地 DPI 工具无法绕过路由器 L4 ACL：请使用 TCP 协议或通过支持 UDP 的 TCP 节点做 dialer-proxy 链式转发。",
        )
    } else if ovs_u53["ok"] == true && ovs_u443["ok"] != true {
        (
            "L7_UDP_DPI",
            "海外 UDP 基础通道可达但 UDP/443 QUIC 被拦截（疑似 L7 UDP-DPI）。建议启用 zapret-forge 的 udp-quic 分组（flowseal_quic_v2_decoy + udplen）进行绕过。",
        )
    } else {
        ("UDP_RESTRICTED", "UDP 通道受限（部分丢弃或无应答），建议优先使用 TCP 协议并按需实测 UDP 策略。")
    };

    let (icmp_class, icmp_verdict) = if ovs_icmp["ok"] == true {
        ("ICMP_OPEN", "海外 ICMP Echo 畅通：若海外 UDP 受限，可考虑双端启用 zapret-obfs.lua udp2icmp 隧道。")
    } else {
        ("L4_ICMP_DROP", "海外 ICMP Echo 被 L4 丢弃：udp2icmp 隧道当前网络不可用，保持纯 TCP 策略链为最优解。")
    };

    let mut recs = Vec::new();
    if udp_class == "L4_UDP_DROP" {
        recs.push("关闭 udp-quic 分组避免无效抓包；所有代理节点走 TCP (AnyTLS / VLESS / SS / Mieru-TCP / CF-WS)。".to_string());
    } else if udp_class == "L7_UDP_DPI" {
        recs.push("开启 udp-quic 分组并启用 flowseal_quic_v2_decoy 绕过 L7 QUIC 拦截。".to_string());
    }
    if ovs_tls["ok"] != true {
        recs.push("海外直连 TLS 被重置/阻断，推荐开启 winws2 内核级 circular 4 策略自动轮换。".to_string());
    } else {
        recs.push("当前基础 TLS 可达（可能已被现有 winws2 护航或位于宽松网络），建议跑 Smart Blockcheck 验证非 TLS 与高敏域名。".to_string());
    }
    let rec_ttl = hops["recommended_fake_ttl"].as_u64().unwrap_or(3);
    recs.push(format!(
        "路径跳数估算最小可达 TTL={}，低 TTL 诱饵安全推荐值 ip_ttl={rec_ttl}。",
        hops["min_working_ttl"].as_u64().map(|v| v.to_string()).unwrap_or_else(|| "未知".into())
    ));

    json!({
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "duration_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
        "physical_source_ip": src_ip,
        "summary": {
            "udp_class": udp_class,
            "udp_verdict": udp_verdict,
            "icmp_class": icmp_class,
            "icmp_verdict": icmp_verdict,
            "recommended_fake_ttl": rec_ttl,
            "min_working_ttl": hops["min_working_ttl"],
            "tcp_tls_direct_ok": ovs_tls["ok"],
            "tcp_http_direct_ok": ovs_http["ok"],
        },
        "probes": {
            "domestic_tls": dom_tls,
            "overseas_tls": ovs_tls,
            "overseas_http": ovs_http,
            "custom_tcp": custom_tcp,
            "domestic_udp53": dom_u53,
            "domestic_udp443_quic": dom_u443,
            "overseas_udp53": ovs_u53,
            "overseas_udp443_quic": ovs_u443,
            "domestic_icmp": dom_icmp,
            "overseas_icmp": ovs_icmp,
            "ttl_hops": hops,
        },
        "recommendations": recs,
    })
}
