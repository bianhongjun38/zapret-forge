//! Transparent local RFC 7230 CRLF-prefix bridge for Cloudflare HTTP/WS/XHTTP edges.
//! Features:
//! - Dual pool schema compatibility (`pool: [{ip}]` and legacy `asia_ips`/`all_ips`)
//! - Dynamic 15s physical NIC source-IP auto-refresh (survives Wi-Fi <-> hotspot switches)
//! - 256-client concurrency cap + strict loopback-only bind check

use crate::config::is_loopback_host;
use crate::probes::{connect_bound, detect_physical_source_ip, round1};
use rand::seq::SliceRandom;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const CF_PORTS: [u16; 5] = [8880, 2052, 2082, 2086, 2095];
const MAX_CONCURRENT_CLIENTS: usize = 256;

pub struct PoolManager {
    pool_path: PathBuf,
    ips: Vec<String>,
    last_check: Instant,
    last_mtime: Option<SystemTime>,
    fail_counts: HashMap<(String, u16), u32>,
    cooldown_until: HashMap<(String, u16), Instant>,
    rr_port_idx: usize,
    sticky_ep: Option<(String, u16)>,
    sticky_until: Instant,
}

impl PoolManager {
    pub fn new(pool_path: PathBuf) -> Self {
        let now = Instant::now();
        let mut pm = Self {
            pool_path,
            ips: Vec::new(),
            last_check: now - Duration::from_secs(120),
            last_mtime: None,
            fail_counts: HashMap::new(),
            cooldown_until: HashMap::new(),
            rr_port_idx: 0,
            sticky_ep: None,
            sticky_until: now,
        };
        pm.reload(true);
        pm
    }

    pub fn len(&self) -> usize {
        self.ips.len()
    }

    pub fn reload(&mut self, force: bool) {
        let now = Instant::now();
        if !force && now.duration_since(self.last_check) < Duration::from_secs(60) {
            return;
        }
        self.last_check = now;
        let Ok(meta) = fs::metadata(&self.pool_path) else { return };
        let mtime = meta.modified().ok();
        if !force && mtime.is_some() && mtime == self.last_mtime {
            return;
        }
        let Ok(raw) = fs::read_to_string(&self.pool_path) else { return };
        let Ok(data) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else { return };

        let mut merged = Vec::new();
        let mut seen = HashSet::new();
        if let Some(arr) = data.get("pool").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(ip) = item.get("ip").and_then(|v| v.as_str()) {
                    let s = ip.trim().to_string();
                    if !s.is_empty() && seen.insert(s.clone()) {
                        merged.push(s);
                    }
                }
            }
        }
        for key in ["asia_ips", "all_ips"] {
            if let Some(arr) = data.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(ip) = item.as_str() {
                        let s = ip.trim().to_string();
                        if !s.is_empty() && seen.insert(s.clone()) {
                            merged.push(s);
                        }
                    }
                }
            }
        }
        self.ips = merged;
        self.last_mtime = mtime;
    }

    pub fn pick_candidates(&mut self, count: usize) -> Vec<(String, u16)> {
        self.reload(false);
        if self.ips.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let split = self.ips.len().min(8);
        let top_ips = &self.ips[..split];
        let rest_ips = &self.ips[split..];

        let mut healthy = Vec::new();
        for ip in top_ips {
            let start = self.rr_port_idx % CF_PORTS.len();
            self.rr_port_idx = self.rr_port_idx.wrapping_add(1);
            for offset in 0..CF_PORTS.len() {
                let port = CF_PORTS[(start + offset) % CF_PORTS.len()];
                let cool = self.cooldown_until.get(&(ip.clone(), port)).copied();
                if cool.map(|t| t <= now).unwrap_or(true) {
                    healthy.push((ip.clone(), port));
                    break;
                }
            }
        }
        if healthy.is_empty() {
            for ip in rest_ips {
                for port in CF_PORTS {
                    let cool = self.cooldown_until.get(&(ip.clone(), port)).copied();
                    if cool.map(|t| t <= now).unwrap_or(true) {
                        healthy.push((ip.clone(), port));
                        break;
                    }
                }
            }
        }
        if healthy.is_empty() {
            self.cooldown_until.clear();
            self.fail_counts.clear();
            healthy = top_ips.iter().map(|ip| (ip.clone(), 8880)).collect();
        }

        let mut rng = rand::thread_rng();
        if let Some(ref ep) = self.sticky_ep {
            let cool = self.cooldown_until.get(ep).copied();
            if now < self.sticky_until && cool.map(|t| t <= now).unwrap_or(true) {
                let mut others: Vec<_> = healthy.into_iter().filter(|x| x != ep).collect();
                others.shuffle(&mut rng);
                let mut res = vec![ep.clone()];
                res.extend(others);
                res.truncate(count);
                return res;
            }
        }
        let head_len = healthy.len().min(6);
        healthy[..head_len].shuffle(&mut rng);
        healthy[head_len..].shuffle(&mut rng);
        healthy.truncate(count);
        if let Some(first) = healthy.first() {
            self.sticky_ep = Some(first.clone());
            self.sticky_until = now + Duration::from_secs(15);
        }
        healthy
    }

    pub fn mark_success(&mut self, ip: &str, port: u16) {
        let key = (ip.to_string(), port);
        self.fail_counts.remove(&key);
        self.cooldown_until.remove(&key);
    }

    pub fn mark_failure(&mut self, ip: &str, port: u16) {
        let key = (ip.to_string(), port);
        if self.sticky_ep.as_ref() == Some(&key) {
            self.sticky_ep = None;
        }
        let cnt = self.fail_counts.get(&key).copied().unwrap_or(0) + 1;
        if cnt >= 2 {
            self.cooldown_until.insert(key.clone(), Instant::now() + Duration::from_secs(1800));
            self.fail_counts.insert(key, 0);
        } else {
            self.fail_counts.insert(key, cnt);
        }
    }
}

struct SourceIpCache {
    enabled: bool,
    cached: Option<String>,
    expires_at: Instant,
}

impl SourceIpCache {
    fn new(enabled: bool) -> Self {
        Self { enabled, cached: None, expires_at: Instant::now() }
    }
    fn get(&mut self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let now = Instant::now();
        if now >= self.expires_at {
            self.cached = detect_physical_source_ip();
            self.expires_at = now + Duration::from_secs(15);
        }
        self.cached.clone()
    }
    fn invalidate(&mut self) {
        self.expires_at = Instant::now();
    }
}

async fn handle_client(
    mut local: TcpStream,
    pool: Arc<Mutex<PoolManager>>,
    src_cache: Arc<Mutex<SourceIpCache>>,
) {
    let _ = local.set_nodelay(true);
    let mut first_buf = vec![0u8; 65536];
    let n = match tokio::time::timeout(Duration::from_secs(15), local.read(&mut first_buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let first_chunk = &first_buf[..n];
    let payload = if first_chunk.starts_with(b"\r\n") {
        first_chunk.to_vec()
    } else {
        let mut p = Vec::with_capacity(n + 2);
        p.extend_from_slice(b"\r\n");
        p.extend_from_slice(first_chunk);
        p
    };

    let candidates = pool.lock().map(|mut p| p.pick_candidates(4)).unwrap_or_default();
    if candidates.is_empty() {
        return;
    }

    let mut remote_opt: Option<(TcpStream, String, u16)> = None;
    for (ip, port) in candidates {
        let src_ip = src_cache.lock().ok().and_then(|mut c| c.get());
        match connect_bound(&ip, port, Duration::from_millis(1500), src_ip.as_deref()).await {
            Ok(stream) => {
                remote_opt = Some((stream, ip, port));
                break;
            }
            Err(_) => {
                if let Ok(mut c) = src_cache.lock() {
                    c.invalidate();
                }
                if let Ok(mut p) = pool.lock() {
                    p.mark_failure(&ip, port);
                }
            }
        }
    }

    let Some((mut remote, ip, port)) = remote_opt else { return };
    let _ = remote.set_nodelay(true);
    if remote.write_all(&payload).await.is_err() {
        if let Ok(mut p) = pool.lock() {
            p.mark_failure(&ip, port);
        }
        return;
    }

    // Peek first downstream chunk to validate CF health
    let mut first_down = vec![0u8; 65536];
    let down_n = match tokio::time::timeout(Duration::from_secs(15), remote.read(&mut first_down)).await {
        Ok(Ok(dn)) if dn > 0 => dn,
        _ => {
            if let Ok(mut p) = pool.lock() {
                p.mark_failure(&ip, port);
            }
            return;
        }
    };
    let head = &first_down[..down_n.min(32)];
    let bad = head.starts_with(b"HTTP/1.1 5")
        || head.starts_with(b"HTTP/1.1 400")
        || head.starts_with(b"HTTP/1.1 403")
        || head.starts_with(b"HTTP/1.1 301");
    if let Ok(mut p) = pool.lock() {
        if bad { p.mark_failure(&ip, port); } else { p.mark_success(&ip, port); }
    }
    if local.write_all(&first_down[..down_n]).await.is_err() {
        return;
    }

    let _ = tokio::time::timeout(
        Duration::from_secs(600),
        tokio::io::copy_bidirectional(&mut local, &mut remote),
    )
    .await;
}

pub async fn run_bridge_server(
    host: &str,
    port: u16,
    pool_path: PathBuf,
    bind_physical: bool,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    if !is_loopback_host(host) {
        return Err(format!("Refusing to bind crlf-bridge to non-loopback host: {host}"));
    }
    let listener = TcpListener::bind((host, port))
        .await
        .map_err(|e| format!("crlf-bridge bind {host}:{port} failed: {e}"))?;
    let pool = Arc::new(Mutex::new(PoolManager::new(pool_path)));
    let src_cache = Arc::new(Mutex::new(SourceIpCache::new(bind_physical)));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else { continue };
                let p = pool.clone();
                let sc = src_cache.clone();
                tokio::spawn(async move {
                    handle_client(stream, p, sc).await;
                    drop(permit);
                });
            }
        }
    }
    Ok(())
}

pub async fn run_bridge_selftest(host: &str, port: u16, pool_path: &Path) -> Value {
    let pm = PoolManager::new(pool_path.to_path_buf());
    let pool_size = pm.len();
    if pool_size == 0 {
        return json!({"ok": false, "skipped": true, "error": "Empty CF IP pool"});
    }

    let src_ip = detect_physical_source_ip();
    let already_up = tokio::time::timeout(Duration::from_millis(350), TcpStream::connect((host, port)))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some();

    let (target_port, stop_tx) = if already_up {
        (port, None)
    } else {
        let Ok(listener) = TcpListener::bind((host, 0)).await else {
            return json!({"ok": false, "error": "Failed to bind ephemeral selftest bridge"});
        };
        let p = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let pool_arc = Arc::new(Mutex::new(pm));
        let sc_arc = Arc::new(Mutex::new(SourceIpCache::new(true)));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => { break; }
                    res = listener.accept() => {
                        if let Ok((s, _)) = res {
                            let pa = pool_arc.clone();
                            let sa = sc_arc.clone();
                            tokio::spawn(async move { handle_client(s, pa, sa).await; });
                        }
                    }
                }
            }
        });
        (p, Some(tx))
    };

    let t0 = Instant::now();
    let res = async {
        let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((host, target_port)))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let req = b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n";
        s.write_all(req).await.map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        let mut chunk = [0u8; 2048];
        while resp.len() < 4096 {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => resp.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        let rtt_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
        let txt = String::from_utf8_lossy(&resp);
        if txt.contains("200 OK") && txt.contains("colo=") {
            let colo = txt.lines().find_map(|l| l.strip_prefix("colo=")).unwrap_or("").trim();
            let ray = txt
                .lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("cf-ray")).map(|(_, v)| v.trim()))
                .unwrap_or("");
            Ok(json!({
                "ok": true, "rtt_ms": rtt_ms, "port": target_port,
                "reused_daemon": already_up, "physical_source_ip": src_ip,
                "pool_size": pool_size, "colo": colo, "cf_ray": ray,
            }))
        } else {
            Ok(json!({"ok": false, "rtt_ms": rtt_ms, "error": format!("Unexpected HTTP reply: {}", &txt[..txt.len().min(140)])}))
        }
    }
    .await;

    if let Some(tx) = stop_tx {
        let _ = tx.send(true);
    }
    res.unwrap_or_else(|e: String| json!({"ok": false, "error": e}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_manager_dual_schema() {
        let dir = std::env::temp_dir().join(format!("zf_pool_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p1 = dir.join("forge-pool.json");
        fs::write(&p1, r#"{"pool":[{"ip":"104.17.1.1"},{"ip":"172.64.2.2"}]}"#).unwrap();
        let pm1 = PoolManager::new(p1);
        assert_eq!(pm1.len(), 2);

        let p2 = dir.join("legacy-pool.json");
        fs::write(&p2, r#"{"asia_ips":["104.18.3.3"],"all_ips":["104.18.3.3","172.67.4.4"]}"#).unwrap();
        let pm2 = PoolManager::new(p2);
        assert_eq!(pm2.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
