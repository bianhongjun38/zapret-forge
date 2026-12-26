//! Multi-subnet (/16 & /24) WS-verified Cloudflare IP pool optimizer (physical NIC bound).

use crate::config::atomic_write_json;
use crate::probes::{connect_bound, detect_physical_source_ip, probe_http, round1};
use chrono::Local;
use rand::Rng;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

const APAC_COLOS: &[&str] = &["HKG", "SIN", "NRT", "KIX", "TPE", "ICN", "SJC", "LAX", "SEA"];

fn parse_cidr_v4(line: &str) -> Option<(u32, u32)> {
    let (ip_s, prefix_s) = line.split_once('/')?;
    let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
    let prefix: u32 = prefix_s.trim().parse().ok()?;
    if prefix > 30 {
        return None;
    }
    let host_bits = 32 - prefix;
    let count = 1u32.checked_shl(host_bits)?;
    let mask = if prefix == 0 { 0 } else { !0u32 << host_bits };
    let net = u32::from(ip) & mask;
    Some((net, count))
}

pub fn sample_cidr_candidates(ranges_file: &Path, per_cidr: usize) -> Vec<String> {
    let Ok(txt) = fs::read_to_string(ranges_file) else { return Vec::new() };
    let mut rng = rand::thread_rng();
    let mut out = Vec::new();
    for raw in txt.trim_start_matches('\u{feff}').lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((net, total)) = parse_cidr_v4(line) else { continue };
        if total <= 4 {
            continue;
        }
        let picks = per_cidr.min((total - 2) as usize).max(1);
        let mut seen = HashSet::new();
        for _ in 0..(picks * 3) {
            if seen.len() >= picks {
                break;
            }
            let off = rng.gen_range(1..(total - 1));
            if seen.insert(off) {
                out.push(Ipv4Addr::from(net + off).to_string());
            }
        }
    }
    out
}

pub async fn probe_cf_ip(ip: &str, port: u16, ws_host: &str, ws_path: &str, src_ip: Option<&str>) -> Value {
    let t0 = Instant::now();
    let timeout = Duration::from_millis(2500);
    let mut colo = "UNK".to_string();
    let mut trace_ok = false;

    if let Ok(mut stream) = connect_bound(ip, port, timeout, src_ip).await {
        let req = b"\r\nGET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
        if tokio::time::timeout(timeout, stream.write_all(req)).await.is_ok() {
            let mut buf = [0u8; 2048];
            if let Ok(Ok(n)) = tokio::time::timeout(timeout, stream.read(&mut buf)).await {
                let txt = String::from_utf8_lossy(&buf[..n]);
                for line in txt.lines() {
                    if let Some(c) = line.strip_prefix("colo=") {
                        colo = c.trim().to_ascii_uppercase();
                        trace_ok = true;
                        break;
                    }
                }
            }
        }
    }

    let mut rtt_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
    if !trace_ok {
        return json!({"ip": ip, "port": port, "ok": false, "colo": colo, "rtt_ms": rtt_ms, "ws_ok": false});
    }

    let mut ws_ok = true;
    if !ws_host.trim().is_empty() {
        let w = probe_http(ip, port, ws_host, ws_path, true, true, Duration::from_secs(3), src_ip).await;
        ws_ok = w["ok"] == true;
        if ws_ok {
            if let Some(ms) = w["rtt_ms"].as_f64() {
                rtt_ms = ms;
            }
        }
    }

    json!({
        "ip": ip,
        "port": port,
        "ok": trace_ok && ws_ok,
        "colo": colo,
        "rtt_ms": rtt_ms,
        "ws_ok": ws_ok,
        "apac": APAC_COLOS.contains(&colo.as_str()),
    })
}

pub fn spread_by_subnet(rows: &[Value], limit: usize) -> Vec<Value> {
    let mut good: Vec<Value> = rows.iter().filter(|r| r["ok"] == true).cloned().collect();
    good.sort_by(|a, b| {
        let ap_a = if a["apac"] == true { 0 } else { 1 };
        let ap_b = if b["apac"] == true { 0 } else { 1 };
        let rtt_a = a["rtt_ms"].as_f64().unwrap_or(9999.0);
        let rtt_b = b["rtt_ms"].as_f64().unwrap_or(9999.0);
        ap_a.cmp(&ap_b).then_with(|| rtt_a.total_cmp(&rtt_b))
    });

    let mut selected: Vec<Value> = Vec::new();
    let mut used_ips = HashSet::new();
    let mut used_16 = HashSet::new();
    let mut used_24 = HashSet::new();

    for r in &good {
        let ip = r["ip"].as_str().unwrap_or_default();
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() != 4 { continue; }
        let s16 = format!("{}.{}", p[0], p[1]);
        let s24 = format!("{}.{}.{}", p[0], p[1], p[2]);
        if used_16.insert(s16) {
            used_24.insert(s24);
            used_ips.insert(ip.to_string());
            selected.push(r.clone());
            if selected.len() >= limit { return selected; }
        }
    }
    for r in &good {
        let ip = r["ip"].as_str().unwrap_or_default();
        if used_ips.contains(ip) { continue; }
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() != 4 { continue; }
        let s24 = format!("{}.{}.{}", p[0], p[1], p[2]);
        if used_24.insert(s24) {
            used_ips.insert(ip.to_string());
            selected.push(r.clone());
            if selected.len() >= limit { return selected; }
        }
    }
    for r in &good {
        let ip = r["ip"].as_str().unwrap_or_default();
        if used_ips.insert(ip.to_string()) {
            selected.push(r.clone());
            if selected.len() >= limit { break; }
        }
    }
    selected
}

pub async fn refresh_cf_pool(
    ranges_file: &Path,
    pool_out: &Path,
    port: u16,
    ws_host: &str,
    ws_path: &str,
    per_cidr: usize,
) -> Result<Value, String> {
    let src_ip = detect_physical_source_ip();
    let candidates = sample_cidr_candidates(ranges_file, per_cidr);
    let sem = Arc::new(Semaphore::new(24));
    let mut handles = Vec::new();
    for ip in candidates.clone() {
        let permit_sem = sem.clone();
        let wh = ws_host.to_string();
        let wp = ws_path.to_string();
        let si = src_ip.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok();
            probe_cf_ip(&ip, port, &wh, &wp, si.as_deref()).await
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    let passed = results.iter().filter(|r| r["ok"] == true).count();
    let ranked = spread_by_subnet(&results, 12);
    let payload = json!({
        "updated_at": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "physical_source_ip": src_ip,
        "port": port,
        "ws_verified": !ws_host.trim().is_empty(),
        "scanned": candidates.len(),
        "passed": passed,
        "pool": ranked,
    });
    atomic_write_json(pool_out, &payload)?;
    Ok(payload)
}
