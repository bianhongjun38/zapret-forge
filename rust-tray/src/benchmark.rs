//! Smart Blockcheck (winws2 --wf-raw-filter & ByeDPI ephemeral isolation), DPI Phase Monitor & 6-Stage Self-Check.

use crate::boundary::run_boundary_probe;
use crate::config::{atomic_write_json, resolve_path, validate_config, CanaryTarget, ForgeConfig};
use crate::crlf_bridge::run_bridge_selftest;
use crate::engines::{detect_available_engines, is_readable_file, is_windows_admin, query_running_engines};
use crate::probes::{detect_physical_source_ip, probe_canary, probe_socks5, round1};
use crate::strategies::{
    compile_byedpi_args, compile_winws1_args, compile_winws2_args, get_strategy, strategy_vault,
    Winws2CompileOpts,
};
use chrono::Local;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn pick_ephemeral_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(0)
}

fn median(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let mid = s.len() / 2;
    Some(if s.len() % 2 == 1 { s[mid] } else { (s[mid - 1] + s[mid]) / 2.0 })
}

fn score_result(passed: usize, total: usize, rtts: &[f64], stealth: u8) -> f64 {
    if total == 0 || passed == 0 {
        return 0.0;
    }
    let cov = passed as f64 / total as f64;
    let p50 = median(rtts).unwrap_or(999.0);
    let latency_bonus = (25.0 - p50.min(500.0) / 20.0).max(0.0);
    round1(cov * 70.0 + latency_bonus + f64::from(stealth))
}

pub fn build_raw_filter(targets: &[CanaryTarget]) -> String {
    let mut clauses = Vec::new();
    for t in targets {
        if let Ok(ip) = t.host.trim().parse::<Ipv4Addr>() {
            if t.port > 0 {
                clauses.push(format!("(ip.DstAddr == {ip} and tcp.DstPort == {})", t.port));
            }
        }
    }
    if clauses.is_empty() {
        "false".into()
    } else {
        format!("outbound and ({})", clauses.join(" or "))
    }
}

pub async fn run_smart_benchmark(
    cfg: &ForgeConfig,
    root: &Path,
    custom_targets: Option<Vec<CanaryTarget>>,
    mode: &str,
    trials: usize,
) -> Value {
    let trials = trials.clamp(1, 5);
    let targets: Vec<CanaryTarget> = custom_targets.unwrap_or_else(|| {
        cfg.canaries
            .iter()
            .filter(|c| !c.host.trim().is_empty() && c.host.trim() != "203.0.113.10")
            .cloned()
            .collect()
    });
    if targets.is_empty() {
        return json!({
            "mode": mode, "ok": false,
            "error": "No real benchmark targets configured (add canaries or enter targets in the box).",
            "results": [],
        });
    }

    if mode == "winws2" || (mode == "auto" && is_windows_admin()) {
        return benchmark_winws2_isolated(cfg, root, &targets, trials).await;
    }
    if mode == "byedpi" || mode == "auto" {
        let ciadpi = resolve_path(root, &cfg.paths.ciadpi_exe);
        if is_readable_file(&ciadpi) {
            return benchmark_byedpi_strategies(cfg, root, &targets, trials).await;
        }
    }

    let src_ip = detect_physical_source_ip();
    let mut rows = Vec::new();
    for t in &targets {
        rows.push(probe_canary(t, src_ip.as_deref()).await);
    }
    let passed = rows.iter().filter(|r| r["ok"] == true).count();
    json!({
        "mode": "direct-baseline",
        "ok": true,
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "physical_source_ip": src_ip,
        "targets_tested": targets.len(),
        "passed": passed,
        "results": rows,
        "note": "Restart as Administrator for isolated winws2 --wf-raw-filter benchmark, or place ciadpi.exe in bin/byedpi/.",
    })
}

async fn benchmark_byedpi_strategies(cfg: &ForgeConfig, root: &Path, targets: &[CanaryTarget], trials: usize) -> Value {
    let exe = resolve_path(root, &cfg.paths.ciadpi_exe);
    let src_ip = detect_physical_source_ip();
    let mut rows = Vec::new();

    for spec in strategy_vault().into_iter().filter(|s| s.transport == "tcp" && !s.byedpi_args.is_empty()) {
        let port = pick_ephemeral_port();
        if port == 0 { continue; }
        let mut cmd = Command::new(&exe);
        cmd.args(["--ip", "127.0.0.1", "--port", &port.to_string()]);
        if let Some(ref ip) = src_ip {
            cmd.args(["--conn-ip", ip]);
        }
        cmd.args(&spec.byedpi_args).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(p) = exe.parent() { cmd.current_dir(p); }
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let Ok(mut child) = cmd.spawn() else { continue };
        tokio::time::sleep(Duration::from_millis(250)).await;

        let mut passed = 0usize;
        let mut total = 0usize;
        let mut rtts = Vec::new();
        let mut per_target = Vec::new();

        for t in targets {
            let mut t_ok = 0usize;
            let mut t_rtts = Vec::new();
            let mut last_err = String::new();
            for _ in 0..trials {
                total += 1;
                let r = probe_socks5(
                    "127.0.0.1",
                    port,
                    &t.host,
                    t.port,
                    &t.probe_mode,
                    &t.sni,
                    &t.expected_cert_sha256,
                    &t.http_host,
                    Duration::from_secs(4),
                )
                .await;
                if r["ok"] == true {
                    passed += 1;
                    t_ok += 1;
                    if let Some(ms) = r["rtt_ms"].as_f64() {
                        rtts.push(ms);
                        t_rtts.push(ms);
                    }
                } else {
                    last_err = r["error"].as_str().unwrap_or("FAIL").to_string();
                }
            }
            per_target.push(json!({
                "id": t.id, "mode": t.probe_mode, "passed": t_ok, "trials": trials,
                "p50_ms": median(&t_rtts).map(round1), "last_error": last_err,
            }));
        }
        let _ = child.kill();
        let _ = child.wait();

        let score = score_result(passed, total, &rtts, spec.stealth_rating);
        let cov = if total > 0 { round1((passed as f64 / total as f64) * 100.0) } else { 0.0 };
        rows.push(json!({
            "strategy_id": spec.id, "name": spec.name, "origin": spec.origin,
            "protocols": spec.protocols, "passed": passed, "total": total,
            "coverage_pct": cov, "p50_ms": median(&rtts).map(round1),
            "score": score, "per_target": per_target,
        }));
    }

    rows.sort_by(|a, b| {
        b["score"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["score"].as_f64().unwrap_or(0.0))
    });
    let chain: Vec<String> = rows
        .iter()
        .filter(|r| r["coverage_pct"].as_f64().unwrap_or(0.0) >= 50.0)
        .take(4)
        .filter_map(|r| r["strategy_id"].as_str().map(String::from))
        .collect();
    json!({
        "mode": "byedpi-isolated", "ok": true,
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "targets_tested": targets.len(), "trials_per_target": trials,
        "results": rows, "recommended_circular_chain": chain,
    })
}

async fn benchmark_winws2_isolated(cfg: &ForgeConfig, root: &Path, targets: &[CanaryTarget], trials: usize) -> Value {
    if !is_windows_admin() {
        return json!({
            "mode": "winws2-isolated", "ok": false, "needs_admin": true,
            "error": "WinDivert isolated benchmark requires Administrator privileges.",
            "results": [],
        });
    }
    let exe = resolve_path(root, &cfg.paths.winws2_exe);
    if !is_readable_file(&exe) {
        return json!({"mode": "winws2-isolated", "ok": false, "error": "winws2.exe not readable", "results": []});
    }
    let src_ip = detect_physical_source_ip();
    let raw_filter = build_raw_filter(targets);
    let target_ips: Vec<String> = targets.iter().map(|t| t.host.trim().to_string()).collect();
    let mut rows = Vec::new();

    for spec in strategy_vault().into_iter().filter(|s| s.transport == "tcp") {
        let Ok(args) = compile_winws2_args(
            cfg,
            root,
            &Winws2CompileOpts {
                override_strategy_id: Some(spec.id),
                raw_filter: Some(&raw_filter),
                extra_target_ips: &target_ips,
                allow_empty_sets: true,
                ..Default::default()
            },
        ) else {
            continue;
        };
        let mut cmd = Command::new(&exe);
        cmd.args(&args).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(p) = exe.parent() { cmd.current_dir(p); }
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let Ok(mut child) = cmd.spawn() else { continue };
        tokio::time::sleep(Duration::from_millis(550)).await;
        if let Ok(Some(st)) = child.try_wait() {
            rows.push(json!({
                "strategy_id": spec.id, "name": spec.name, "origin": spec.origin,
                "protocols": spec.protocols, "passed": 0, "total": targets.len() * trials,
                "coverage_pct": 0.0, "p50_ms": Value::Null, "score": 0.0,
                "error": format!("winws2 exited: {st}"), "per_target": [],
            }));
            continue;
        }

        let mut passed = 0usize;
        let mut total = 0usize;
        let mut rtts = Vec::new();
        for t in targets {
            for _ in 0..trials {
                total += 1;
                let r = probe_canary(t, src_ip.as_deref()).await;
                if r["ok"] == true {
                    passed += 1;
                    if let Some(ms) = r["rtt_ms"].as_f64() { rtts.push(ms); }
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let score = score_result(passed, total, &rtts, spec.stealth_rating);
        let cov = if total > 0 { round1((passed as f64 / total as f64) * 100.0) } else { 0.0 };
        rows.push(json!({
            "strategy_id": spec.id, "name": spec.name, "origin": spec.origin,
            "protocols": spec.protocols, "passed": passed, "total": total,
            "coverage_pct": cov, "p50_ms": median(&rtts).map(round1), "score": score,
        }));
    }

    rows.sort_by(|a, b| {
        b["score"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["score"].as_f64().unwrap_or(0.0))
    });
    let chain: Vec<String> = rows
        .iter()
        .filter(|r| r["coverage_pct"].as_f64().unwrap_or(0.0) >= 50.0)
        .take(4)
        .filter_map(|r| r["strategy_id"].as_str().map(String::from))
        .collect();
    json!({
        "mode": "winws2-isolated", "ok": true,
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "physical_source_ip": src_ip, "raw_filter": raw_filter,
        "targets_tested": targets.len(), "trials_per_target": trials,
        "results": rows, "recommended_circular_chain": chain,
    })
}

pub async fn probe_dpi_phase(ciadpi_exe: &Path, target: &CanaryTarget) -> Value {
    let src_ip = detect_physical_source_ip();
    let direct = probe_canary(target, src_ip.as_deref()).await;
    let vectors: Vec<(&str, Vec<&str>)> = if target.probe_mode == "tls" {
        vec![
            ("byedpi_splitSNI", vec!["-s", "1+s"]),
            ("byedpi_tlsrec", vec!["-r", "1+s"]),
            ("byedpi_oob", vec!["-o1", "-s1", "-An"]),
        ]
    } else {
        vec![("byedpi_split2", vec!["-s2", "-An"]), ("byedpi_oob_all", vec!["-o1", "-s1", "-An"])]
    };

    let mut vec_map = serde_json::Map::new();
    let mut any_ok = false;
    for (name, vargs) in vectors {
        let r = if !is_readable_file(ciadpi_exe) {
            json!({"ok": false, "state": "MISSING_BIN", "error": "ciadpi unreadable"})
        } else {
            let port = pick_ephemeral_port();
            let mut cmd = Command::new(ciadpi_exe);
            cmd.args(["--ip", "127.0.0.1", "--port", &port.to_string()]);
            if let Some(ref ip) = src_ip { cmd.args(["--conn-ip", ip]); }
            cmd.args(&vargs).stdout(Stdio::null()).stderr(Stdio::null());
            if let Some(p) = ciadpi_exe.parent() { cmd.current_dir(p); }
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(mut child) = cmd.spawn() {
                tokio::time::sleep(Duration::from_millis(350)).await;
                let res = probe_socks5(
                    "127.0.0.1", port, &target.host, target.port, &target.probe_mode,
                    &target.sni, &target.expected_cert_sha256, &target.http_host, Duration::from_secs(5),
                )
                .await;
                let _ = child.kill();
                let _ = child.wait();
                res
            } else {
                json!({"ok": false, "error": "spawn failed"})
            }
        };
        if r["ok"] == true { any_ok = true; }
        vec_map.insert(name.into(), r);
    }

    let phase = if direct["ok"] == true {
        "LOOSE_OR_PROTECTED"
    } else if any_ok {
        "STRICT_DPI_BYPASSABLE"
    } else if direct["state"] == "SYN_TIMEOUT" {
        "SYN_COOLDOWN_OR_IP_BLOCK"
    } else {
        "STRICT_OR_UNREACHABLE"
    };
    json!({
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "physical_source_ip": src_ip,
        "latest_phase": phase,
        "rounds": [{"round": 1, "phase": phase, "direct": direct, "vectors": vec_map}],
    })
}

pub fn read_legacy_winws_status(cfg: &ForgeConfig) -> Option<Value> {
    let raw = cfg.legacy_winws.status_file.trim();
    if raw.is_empty() {
        return None;
    }
    let txt = std::fs::read_to_string(raw).ok()?;
    serde_json::from_str(txt.trim_start_matches('\u{feff}')).ok()
}

/// Returns the active legacy engine name (e.g. "winws2" or "winws") if the external
/// winws-dpi-shield status file was updated within `max_age_sec` seconds.
pub fn legacy_winws_fresh_engine(cfg: &ForgeConfig, max_age_sec: u64) -> Option<String> {
    let raw = cfg.legacy_winws.status_file.trim();
    if raw.is_empty() {
        return None;
    }
    let mtime = std::fs::metadata(raw).ok()?.modified().ok()?;
    let age = mtime.elapsed().ok()?.as_secs();
    if age > max_age_sec {
        return None;
    }
    let val = read_legacy_winws_status(cfg)?;
    let eng = val["engine"].as_str().unwrap_or("winws2").trim().to_ascii_lowercase();
    Some(if eng.is_empty() { "winws2".to_string() } else { eng })
}

pub async fn run_full_selfcheck(
    cfg: &ForgeConfig,
    root: &Path,
    config_path: &Path,
    include_boundary: bool,
    include_bridge: bool,
) -> Value {
    let t0 = Instant::now();
    let mut checks: Vec<Value> = Vec::new();

    // Stage 1: Config & Binaries
    let cfg_errs = validate_config(cfg, Some(root));
    let engines = detect_available_engines(cfg, root);
    let flua = resolve_path(root, &cfg.paths.forge_lua_dir);
    let forge_lua_ok = is_readable_file(&flua.join("forge-allproto.lua"))
        && is_readable_file(&flua.join("forge-telemetry.lua"));
    let any_engine = engines["winws2"]["available"] == true
        || engines["winws"]["available"] == true
        || engines["byedpi"]["available"] == true;
    checks.push(json!({
        "stage": "config_and_binaries",
        "ok": cfg_errs.is_empty() && any_engine && forge_lua_ok,
        "config_errors": cfg_errs,
        "forge_lua_ok": forge_lua_ok,
        "engines": engines,
    }));

    // Stage 2: Compiler Dry-Run
    let src_ip = detect_physical_source_ip();
    let mut compile_ok = true;
    let mut cdet = serde_json::Map::new();
    match compile_winws2_args(cfg, root, &Winws2CompileOpts { allow_empty_sets: true, ..Default::default() }) {
        Ok(w2) => {
            cdet.insert("winws2_arg_count".into(), json!(w2.len()));
            cdet.insert("winws2_circular".into(), json!(w2.iter().any(|a| a.contains("circular:"))));
            cdet.insert("winws2_allproto".into(), json!(w2.iter().any(|a| a.contains("payload=all"))));
        }
        Err(e) => {
            compile_ok = false;
            cdet.insert("winws2_error".into(), json!(e));
        }
    }
    if let Ok(w1) = compile_winws1_args(cfg, root, None, true) {
        cdet.insert("winws1_arg_count".into(), json!(w1.len()));
    }
    let bd = compile_byedpi_args(cfg, None, src_ip.as_deref());
    cdet.insert("byedpi_conn_ip".into(), json!(src_ip.as_ref().map(|ip| bd.contains(ip)).unwrap_or(false)));
    checks.push(json!({"stage": "compiler_dryrun", "ok": compile_ok, "details": cdet}));

    // Stage 3: Runtime & Legacy Coexistence
    let running = query_running_engines();
    let byedpi_open = StdTcpStream::connect_timeout(
        &format!("{}:{}", cfg.byedpi.listen_host, cfg.byedpi.listen_port).parse().unwrap_or_else(|_| "127.0.0.1:13100".parse().unwrap()),
        Duration::from_millis(350),
    )
    .is_ok();
    let any_running = !running["winws2.exe"].as_array().map(|a| a.is_empty()).unwrap_or(true)
        || !running["winws.exe"].as_array().map(|a| a.is_empty()).unwrap_or(true)
        || !running["ciadpi.exe"].as_array().map(|a| a.is_empty()).unwrap_or(true);
    checks.push(json!({
        "stage": "runtime_and_legacy_coexistence",
        "ok": any_running,
        "physical_source_ip": src_ip,
        "running_processes": running,
        "byedpi_port_open": {"port": cfg.byedpi.listen_port, "open": byedpi_open},
    }));

    // Stage 4: Live Multi-Protocol Canaries
    let real_canaries: Vec<&CanaryTarget> = cfg
        .canaries
        .iter()
        .filter(|c| !c.host.trim().is_empty() && c.host.trim() != "203.0.113.10")
        .collect();
    let mut canary_results = Vec::new();
    for c in &real_canaries {
        canary_results.push(probe_canary(c, src_ip.as_deref()).await);
    }
    let byedpi_probe = if byedpi_open && !real_canaries.is_empty() {
        let target = real_canaries
            .iter()
            .find(|c| c.id == cfg.byedpi.probe_target_id)
            .copied()
            .unwrap_or(real_canaries[0]);
        Some(
            probe_socks5(
                &cfg.byedpi.listen_host,
                cfg.byedpi.listen_port,
                &target.host,
                target.port,
                &target.probe_mode,
                &target.sni,
                &target.expected_cert_sha256,
                &target.http_host,
                Duration::from_secs(5),
            )
            .await,
        )
    } else {
        None
    };

    let req_pairs: Vec<_> = real_canaries.iter().zip(canary_results.iter()).filter(|(c, _)| c.required).collect();
    let req_ok = req_pairs.iter().all(|(_, r)| r["ok"] == true);
    let canaries_ok = req_ok && byedpi_probe.as_ref().map(|p| p["ok"] == true).unwrap_or(true);
    checks.push(json!({
        "stage": "live_canaries",
        "ok": canaries_ok,
        "passed": canary_results.iter().filter(|r| r["ok"] == true).count(),
        "total": canary_results.len(),
        "required_passed": req_pairs.iter().filter(|(_, r)| r["ok"] == true).count(),
        "required_total": req_pairs.len(),
        "results": canary_results,
        "byedpi_orthogonal": byedpi_probe,
    }));

    // Stage 5: CRLF Bridge Self-Test
    if include_bridge {
        let pool_path = resolve_path(root, &cfg.cf_pool.pool_file);
        let br = run_bridge_selftest(&cfg.crlf_bridge.listen_host, cfg.crlf_bridge.listen_port, &pool_path).await;
        checks.push(json!({"stage": "crlf_bridge_selftest", "ok": br["ok"] == true, "result": br}));
    }

    // Stage 6: 6-Dim Boundary
    if include_boundary {
        let first_tls = real_canaries.iter().find(|c| c.probe_mode == "tls").copied();
        let bnd = run_boundary_probe(
            first_tls.map(|c| c.host.as_str()).unwrap_or("1.1.1.1"),
            first_tls.map(|c| c.port).unwrap_or(443),
            first_tls.and_then(|c| if c.sni.is_empty() { None } else { Some(c.sni.as_str()) }).unwrap_or("cloudflare.com"),
            None,
        )
        .await;
        let _ = atomic_write_json(&resolve_path(root, &cfg.paths.state_dir).join("boundary-latest.json"), &bnd);
        checks.push(json!({"stage": "network_boundary", "ok": true, "summary": bnd["summary"]}));
    }

    let overall_ok = checks.iter().all(|c| c["ok"] == true);
    let _ = get_strategy("campus_syndata_badseq");
    json!({
        "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "duration_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
        "overall_ok": overall_ok,
        "config_path": config_path.to_string_lossy(),
        "checks": checks,
    })
}
