//! Dual-Loop Self-Healing Watchdog (in-process Tokio supervisor with instant Notify hot-reload,
//! anti-poisoning SYN_TIMEOUT vs DPI_FAIL state machine, SSD-friendly telemetry throttling,
//! crash-loop backoff, and co-supervised RFC 7230 CRLF bridge).

use crate::boundary::run_boundary_probe;
use crate::config::{atomic_write_json, load_config, resolve_path, ForgeConfig};
use crate::crlf_bridge::run_bridge_server;
use crate::engines::{detect_available_engines, EngineSupervisor};
use crate::privacy::redact_secrets_text;
use crate::probes::{detect_physical_source_ip, probe_canary, probe_socks5};
use crate::strategies::{compile_winws2_args, Winws2CompileOpts};
use chrono::Local;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{watch, Notify};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct LiveDaemonStatus {
    pub running: bool,
    pub state: String,
    pub primary_engine: String,
    pub active_strategy: String,
    pub macro_rotations: u32,
    pub note: String,
}

impl Default for LiveDaemonStatus {
    fn default() -> Self {
        Self {
            running: false,
            state: "STANDBY".into(),
            primary_engine: String::new(),
            active_strategy: "campus_syndata_badseq".into(),
            macro_rotations: 0,
            note: "Ready (click Start Engine in Tray or Web UI)".into(),
        }
    }
}

pub struct DaemonController {
    pub config_path: PathBuf,
    pub reload_notify: Arc<Notify>,
    pub status: Arc<Mutex<LiveDaemonStatus>>,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl DaemonController {
    pub fn new(config_path: PathBuf) -> Self {
        let active_strategy = load_config(&config_path)
            .map(|(c, _)| c.active_strategy)
            .unwrap_or_else(|_| "campus_syndata_badseq".into());
        let st = LiveDaemonStatus { active_strategy, ..Default::default() };
        Self {
            config_path,
            reload_notify: Arc::new(Notify::new()),
            status: Arc::new(Mutex::new(st)),
            stop_tx: Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.status.lock().map(|s| s.running).unwrap_or(false)
    }

    pub fn snapshot(&self) -> LiveDaemonStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn set_standby_state(&self, state: &str, note: &str) {
        if let Ok(mut st) = self.status.lock() {
            st.running = false;
            st.state = state.to_string();
            st.note = note.to_string();
        }
    }

    pub fn notify_reload(&self) {
        if let Ok((cfg, _)) = load_config(&self.config_path) {
            if let Ok(mut st) = self.status.lock() {
                st.active_strategy = cfg.active_strategy;
            }
        }
        self.reload_notify.notify_one();
    }

    pub fn start(self: &Arc<Self>, rt: &tokio::runtime::Handle) -> bool {
        let mut guard = self.stop_tx.lock().unwrap();
        if guard.is_some() {
            return false;
        }
        let (tx, rx) = watch::channel(false);
        *guard = Some(tx);
        drop(guard);

        if let Ok(mut st) = self.status.lock() {
            st.running = true;
            st.state = "STARTING".into();
            st.note = "Booting engines...".into();
        }
        let ctrl = self.clone();
        rt.spawn(async move {
            run_watchdog_loop(ctrl, rx).await;
        });
        true
    }

    pub fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().unwrap().take() {
            let _ = tx.send(true);
        }
        if let Ok(mut st) = self.status.lock() {
            st.running = false;
            st.state = "STANDBY".into();
            st.note = "Stopped".into();
        }
    }
}

fn append_log(log_file: &PathBuf, msg: &str) {
    let safe = redact_secrets_text(msg, false);
    let line = format!("[{}] {safe}\n", Local::now().format("%Y-%m-%d %H:%M:%S"));
    if let Ok(meta) = fs::metadata(log_file) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::rename(log_file, log_file.with_extension("log.1"));
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_file) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn compute_compiled_sig(cfg: &ForgeConfig, root: &std::path::Path, override_id: Option<&str>) -> String {
    match compile_winws2_args(
        cfg,
        root,
        &Winws2CompileOpts {
            override_strategy_id: override_id,
            allow_empty_sets: true,
            require_auto_lua: true,
            ..Default::default()
        },
    ) {
        Ok(args) => {
            let digest = Sha256::digest(args.join("\0").as_bytes());
            hex::encode(&digest[..8])
        }
        Err(_) => String::new(),
    }
}

async fn run_watchdog_loop(ctrl: Arc<DaemonController>, mut shutdown: watch::Receiver<bool>) {
    let (mut cfg, mut root) = match load_config(&ctrl.config_path) {
        Ok(v) => v,
        Err(e) => {
            if let Ok(mut st) = ctrl.status.lock() {
                st.running = false;
                st.state = "ERROR".into();
                st.note = e;
            }
            return;
        }
    };

    let state_dir = resolve_path(&root, &cfg.paths.state_dir);
    let log_dir = resolve_path(&root, &cfg.paths.log_dir);
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::create_dir_all(&log_dir);
    let telemetry_path = state_dir.join("telemetry.json");
    let boundary_path = state_dir.join("boundary-latest.json");
    let log_file = log_dir.join("watchdog.log");
    let started_at = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();

    let mut sup = EngineSupervisor::new(cfg.clone(), root.clone());
    append_log(&log_file, "zapret-forge-tray watchdog starting...");

    let (b_ok, b_msg) = sup.start_byedpi();
    append_log(&log_file, &format!("Orthogonal ByeDPI: ok={b_ok} ({b_msg})"));
    if cfg.spoofdpi.enabled {
        let (s_ok, s_msg) = sup.start_spoofdpi();
        append_log(&log_file, &format!("Orthogonal SpoofDPI: ok={s_ok} ({s_msg})"));
    }

    let mut bridge_stop_tx: Option<watch::Sender<bool>> = None;
    let maybe_start_bridge = |cfg: &ForgeConfig, root: &std::path::Path, stop_slot: &mut Option<watch::Sender<bool>>| {
        if cfg.crlf_bridge.enabled && stop_slot.is_none() {
            let (btx, brx) = watch::channel(false);
            *stop_slot = Some(btx);
            let host = cfg.crlf_bridge.listen_host.clone();
            let port = cfg.crlf_bridge.listen_port;
            let pool = resolve_path(root, &cfg.cf_pool.pool_file);
            let bind_phys = cfg.crlf_bridge.bind_physical;
            let lf = log_file.clone();
            tokio::spawn(async move {
                if let Err(e) = run_bridge_server(&host, port, pool, bind_phys, brx).await {
                    append_log(&lf, &format!("CRLF bridge stopped: {e}"));
                }
            });
            append_log(&log_file, &format!("CRLF bridge started on {}:{}", cfg.crlf_bridge.listen_host, cfg.crlf_bridge.listen_port));
        } else if !cfg.crlf_bridge.enabled {
            if let Some(tx) = stop_slot.take() {
                let _ = tx.send(true);
            }
        }
    };
    maybe_start_bridge(&cfg, &root, &mut bridge_stop_tx);

    let (eng, ok, msg) = sup.start_primary(None, None);
    append_log(&log_file, &format!("Primary engine boot: engine={eng} ok={ok} ({msg})"));

    let mut active_override: Option<String> = None;
    let mut compiled_sig = compute_compiled_sig(&cfg, &root, None);
    let mut config_mtime: Option<SystemTime> = fs::metadata(&ctrl.config_path).ok().and_then(|m| m.modified().ok());
    let mut dpi_fail_streak = 0u32;
    let mut macro_rotations = 0u32;
    let mut fallback_idx = 0usize;
    let mut on_fallback_rounds = 0u32;
    let mut last_rotate = Instant::now() - Duration::from_secs(3600);
    let mut last_src_ip: Option<String> = None;
    let mut crash_streak = 0u32;
    let mut next_restart_allowed = Instant::now();
    let mut last_tel_sig = String::new();
    let mut last_tel_write = Instant::now() - Duration::from_secs(3600);

    loop {
        if *shutdown.borrow() {
            break;
        }

        // 1. Mtime-guarded hot-reload
        let cur_mtime = fs::metadata(&ctrl.config_path).ok().and_then(|m| m.modified().ok());
        if cur_mtime != config_mtime {
            if let Ok((new_cfg, new_root)) = load_config(&ctrl.config_path) {
                cfg = new_cfg;
                root = new_root;
                sup.cfg = cfg.clone();
                config_mtime = cur_mtime;
                let new_sig = compute_compiled_sig(&cfg, &root, active_override.as_deref());
                if !new_sig.is_empty() && new_sig != compiled_sig {
                    append_log(&log_file, "Config change detected; hot-reloading primary engine...");
                    active_override = None;
                    let (e, ok, m) = sup.start_primary(None, None);
                    compiled_sig = compute_compiled_sig(&cfg, &root, None);
                    append_log(&log_file, &format!("Hot-reload result: engine={e} ok={ok} ({m})"));
                }
            }
        }
        maybe_start_bridge(&cfg, &root, &mut bridge_stop_tx);

        // 2. Kernel Lua FORGE_ROTATE telemetry
        for ev in sup.poll_kernel_rotations() {
            append_log(
                &log_file,
                &format!(
                    "[KERNEL circular] host={} rotated {} -> {}/{}",
                    ev["host"].as_str().unwrap_or("?"),
                    ev["from"],
                    ev["to"],
                    ev["total"]
                ),
            );
        }

        // 3. Network interface switch boundary re-probe
        let cur_ip = detect_physical_source_ip();
        if cfg.watchdog.network_reprobe_on_change && cur_ip.is_some() && last_src_ip.is_some() && cur_ip != last_src_ip {
            append_log(&log_file, "Physical NIC changed; running 6-dim boundary re-probe...");
            let rep = run_boundary_probe("1.1.1.1", 443, "cloudflare.com", None).await;
            let _ = atomic_write_json(&boundary_path, &rep);
        }
        last_src_ip = cur_ip.clone();

        // 4. Engine liveness + crash-loop exponential backoff
        if !sup.is_primary_alive() {
            let now = Instant::now();
            if now >= next_restart_allowed {
                crash_streak = crash_streak.saturating_add(1);
                let backoff = (5u64 * (1u64 << crash_streak.saturating_sub(1).min(4))).min(120);
                next_restart_allowed = now + Duration::from_secs(backoff);
                append_log(&log_file, &format!("Primary engine stopped (streak={crash_streak}); restarting..."));
                let (e, ok, m) = sup.start_primary(active_override.as_deref(), None);
                append_log(&log_file, &format!("Restart result: engine={e} ok={ok} ({m})"));
                if ok {
                    crash_streak = 0;
                    next_restart_allowed = Instant::now();
                }
            }
        } else {
            crash_streak = 0;
        }
        if cfg.byedpi.enabled && !sup.is_byedpi_alive() {
            let (bo, bm) = sup.start_byedpi();
            append_log(&log_file, &format!("ByeDPI revive: ok={bo} ({bm})"));
        }

        // 5. Active multi-protocol canary probes + Anti-Poisoning state machine
        let active_canaries: Vec<_> = cfg
            .canaries
            .iter()
            .filter(|c| !c.host.trim().is_empty() && c.host.trim() != "203.0.113.10")
            .cloned()
            .collect();
        let mut results = Vec::new();
        for c in &active_canaries {
            results.push(probe_canary(c, cur_ip.as_deref()).await);
        }
        let byedpi_res = if cfg.byedpi.enabled && !active_canaries.is_empty() {
            let target = active_canaries
                .iter()
                .find(|c| c.id == cfg.byedpi.probe_target_id)
                .unwrap_or(&active_canaries[0]);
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

        let mut req_ok = true;
        let mut req_dpi_fail = false;
        let mut req_syn_timeout = false;
        for (c, r) in active_canaries.iter().zip(results.iter()) {
            if !c.required { continue; }
            if r["ok"] != true {
                req_ok = false;
                if r["state"] == "SYN_TIMEOUT" { req_syn_timeout = true; } else { req_dpi_fail = true; }
            }
        }
        let only_syn_timeout = req_syn_timeout && !req_dpi_fail;

        let (state_str, note_str, force_write, syn_cooldown) = if req_ok {
            dpi_fail_streak = 0;
            if active_override.is_some() {
                on_fallback_rounds += 1;
                if on_fallback_rounds >= cfg.watchdog.primary_retry_rounds.max(5) {
                    append_log(&log_file, "Fallback stable; restoring primary circular profile...");
                    active_override = None;
                    on_fallback_rounds = 0;
                    let (e, ok, m) = sup.start_primary(None, None);
                    compiled_sig = compute_compiled_sig(&cfg, &root, None);
                    append_log(&log_file, &format!("Restored primary: engine={e} ok={ok} ({m})"));
                }
            }
            ("HEALTHY", "", false, false)
        } else if only_syn_timeout {
            dpi_fail_streak = 0;
            append_log(&log_file, "SYN_TIMEOUT cooldown detected; holding strategy to avoid self-poisoning.");
            ("SYN_COOLDOWN", "Holding strategy during SYN timeout", true, true)
        } else {
            dpi_fail_streak += 1;
            let fail_th = cfg.watchdog.fail_threshold.max(1);
            let rot_cd = Duration::from_secs(cfg.watchdog.rotate_cooldown_sec.max(10));
            if dpi_fail_streak >= fail_th && last_rotate.elapsed() >= rot_cd {
                macro_rotations += 1;
                last_rotate = Instant::now();
                dpi_fail_streak = 0;
                on_fallback_rounds = 0;
                let next_strat = if !cfg.fallback_strategies.is_empty() {
                    let s = cfg.fallback_strategies[fallback_idx % cfg.fallback_strategies.len()].clone();
                    fallback_idx += 1;
                    Some(s)
                } else {
                    None
                };
                active_override = next_strat.clone();
                let (e, ok, m) = sup.start_primary(active_override.as_deref(), None);
                compiled_sig = compute_compiled_sig(&cfg, &root, active_override.as_deref());
                append_log(&log_file, &format!("Macro rotation #{macro_rotations} -> {:?}: engine={e} ok={ok} ({m})", next_strat));
                ("ROTATED", "Rotated to fallback strategy", true, false)
            } else {
                ("DEGRADED", "Required canary L7 DPI failure", true, false)
            }
        };

        let active_strat = active_override.clone().unwrap_or_else(|| cfg.active_strategy.clone());
        if let Ok(mut st) = ctrl.status.lock() {
            st.running = true;
            st.state = state_str.into();
            st.primary_engine = sup.primary_engine.clone();
            st.active_strategy = active_strat.clone();
            st.macro_rotations = macro_rotations;
            st.note = note_str.into();
        }

        // SSD-friendly telemetry throttling (180s default when HEALTHY & unchanged)
        let probe_summary = json!({
            "physical_source_ip": cur_ip,
            "required_ok": req_ok,
            "required_dpi_fail": req_dpi_fail,
            "required_syn_timeout": only_syn_timeout,
            "passed": results.iter().filter(|r| r["ok"] == true).count(),
            "total": results.len(),
            "canaries": results,
            "byedpi": byedpi_res,
        });
        let primary_alive = sup.is_primary_alive();
        let tel_sig = format!(
            "{state_str}|{note_str}|{}|{primary_alive}|{active_strat}|{macro_rotations}|{dpi_fail_streak}|{syn_cooldown}|{:?}|{}",
            sup.primary_engine,
            cur_ip,
            sup.rotation_events.len()
        );
        let flush_sec = Duration::from_secs(cfg.watchdog.telemetry_flush_sec.max(30));
        if force_write || state_str != "HEALTHY" || tel_sig != last_tel_sig || last_tel_write.elapsed() >= flush_sec {
            let klen = sup.rotation_events.len();
            let kslice = &sup.rotation_events[klen.saturating_sub(20)..];
            let payload = json!({
                "updated_at": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                "started_at": started_at,
                "state": state_str,
                "note": note_str,
                "primary_engine": sup.primary_engine,
                "primary_alive": primary_alive,
                "circular_enabled": cfg.circular_enabled,
                "active_strategy": active_strat,
                "macro_rotations": macro_rotations,
                "dpi_fail_streak": dpi_fail_streak,
                "syn_cooldown": syn_cooldown,
                "physical_source_ip": cur_ip,
                "probes": probe_summary,
                "kernel_rotations": kslice,
                "engines_available": detect_available_engines(&cfg, &root),
                "stderr_tail": redact_secrets_text(&sup.read_stderr_tail(250), false),
            });
            let _ = atomic_write_json(&telemetry_path, &payload);
            last_tel_sig = tel_sig;
            last_tel_write = Instant::now();
        }

        let wait_sec = if syn_cooldown {
            cfg.watchdog.cooldown_check_interval_sec.max(cfg.watchdog.check_interval_sec).max(10)
        } else {
            cfg.watchdog.check_interval_sec.max(5)
        };
        tokio::select! {
            _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
            _ = ctrl.reload_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(wait_sec)) => {}
        }
    }

    if let Some(tx) = bridge_stop_tx.take() {
        let _ = tx.send(true);
    }
    sup.stop_all();
    append_log(&log_file, "zapret-forge-tray watchdog stopped cleanly.");
}
