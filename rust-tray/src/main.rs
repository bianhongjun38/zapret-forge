//! zapret-forge-tray: Ultra-lightweight silent Windows system-tray anti-DPI workbench.
//! Compiles with `#![windows_subsystem = "windows"]` in release builds so zero black console
//! window ever appears, while supporting CLI verification flags (`--doctor`, `--export-sanitized`).

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod benchmark;
mod boundary;
mod cf_pool;
mod config;
mod crlf_bridge;
mod engines;
mod nodes;
mod privacy;
mod probes;
mod server;
mod strategies;
mod tray;
mod watchdog;

use clap::Parser;
use config::{atomic_write_json, load_config, resolve_path, validate_config, ForgeConfig};
use benchmark::legacy_winws_fresh_engine;
use engines::{detect_available_engines, is_local_port_listening, is_windows_admin, query_running_engines};
use probes::detect_physical_source_ip;
use rust_embed::RustEmbed;
use server::{bind_loopback_listener, build_router, AppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use watchdog::DaemonController;

#[derive(RustEmbed)]
#[folder = "../lua/"]
struct LuaAssets;

const EMBEDDED_CF_RANGES: &str = include_str!("../../config/cf-official-ranges.txt");
const EMBEDDED_EXCLUDE_PRIVATE: &str = include_str!("../../config/lists/exclude-private.txt");

#[derive(Parser, Debug)]
#[command(name = "zapret-forge-tray", version, about = "Silent Windows Tray Anti-DPI Workbench")]
struct Cli {
    /// Path to forge.json (defaults to <exe_dir>/config/forge.json)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Web Console port override (loopback 127.0.0.1 only)
    #[arg(long)]
    port: Option<u16>,

    /// Open Web Console in default browser on startup
    #[arg(long)]
    open: bool,

    /// Start silently in system tray without opening Web Console (used by Windows autostart)
    #[arg(long)]
    silent: bool,

    /// Auto-start the anti-DPI watchdog daemon immediately on boot
    #[arg(long)]
    autostart_daemon: bool,

    /// Run headless (HTTP console + daemon without system tray loop)
    #[arg(long)]
    headless: bool,

    /// Print config & engine diagnostics and exit
    #[arg(long)]
    doctor: bool,

    /// Print 100% privacy-sanitized diagnostics JSON and exit
    #[arg(long)]
    export_sanitized: bool,
}

fn default_config_path() -> PathBuf {
    let cwd_live = PathBuf::from("config").join("forge.json");
    if cwd_live.exists() {
        return cwd_live;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let live = dir.join("config").join("forge.json");
            if live.exists() {
                return live;
            }
            let ex = dir.join("config").join("forge.example.json");
            if ex.exists() {
                return ex;
            }
            return live;
        }
    }
    cwd_live
}

fn write_if_missing(path: &Path, bytes: &[u8]) {
    if path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, bytes);
}

/// Materialize bundled Lua plugins and static CIDR/exclude templates on first run (never overwrites user edits).
fn materialize_bundled_assets(root: &Path, config_path: &Path) {
    let lua_dir = root.join("lua");
    for file in LuaAssets::iter() {
        if let Some(content) = LuaAssets::get(file.as_ref()) {
            write_if_missing(&lua_dir.join(file.as_ref()), content.data.as_ref());
        }
    }
    write_if_missing(&root.join("config").join("cf-official-ranges.txt"), EMBEDDED_CF_RANGES.as_bytes());
    write_if_missing(
        &root.join("config").join("lists").join("exclude-private.txt"),
        EMBEDDED_EXCLUDE_PRIVATE.as_bytes(),
    );
    let _ = fs::create_dir_all(root.join("state").join("lists"));
    let _ = fs::create_dir_all(root.join("logs"));
    if !config_path.exists() {
        let _ = atomic_write_json(config_path, &ForgeConfig::default());
    }
}

fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);
    let (cfg, root) = load_config(&config_path).unwrap_or_else(|_| {
        let root = config::project_root_from_config(&config_path);
        (ForgeConfig::default(), root)
    });

    if cli.doctor {
        let errs = validate_config(&cfg, Some(&root));
        let avail = detect_available_engines(&cfg, &root);
        let phys = detect_physical_source_ip().unwrap_or_else(|| "NOT DETECTED".into());
        println!("zapret-forge-tray v{} Doctor", env!("CARGO_PKG_VERSION"));
        println!("  Config       : {} ({})", config_path.display(), if errs.is_empty() { "OK".into() } else { errs.join("; ") });
        println!("  Physical NIC : {phys}");
        println!("  winws2       : available={} circular_ready={}", avail["winws2"]["available"], avail["winws2"]["circular_ready"]);
        println!("  winws (v1)   : available={}", avail["winws"]["available"]);
        println!("  ByeDPI       : available={}", avail["byedpi"]["available"]);
        std::process::exit(if errs.is_empty() { 0 } else { 1 });
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    if cli.export_sanitized {
        let daemon = Arc::new(DaemonController::new(config_path.clone()));
        let st = AppState::new(config_path, cfg.web_ui.port, daemon, rt.handle().clone());
        let san = st.build_overview(true);
        println!("{}", serde_json::to_string_pretty(&san).unwrap_or_else(|_| "{}".into()));
        return;
    }

    materialize_bundled_assets(&root, &config_path);

    let host = if config::is_loopback_host(&cfg.web_ui.host) {
        cfg.web_ui.host.clone()
    } else {
        "127.0.0.1".to_string()
    };
    let port = cli.port.unwrap_or(cfg.web_ui.port);
    let ui_url = format!("http://{host}:{port}");

    #[cfg(windows)]
    let _instance_guard = if !cli.headless {
        match tray::acquire_single_instance() {
            Some(g) => Some(g),
            None => {
                // Already running in system tray -> just open the live Web Console and exit cleanly!
                tray::open_url(&ui_url);
                return;
            }
        }
    } else {
        None
    };

    let daemon = Arc::new(DaemonController::new(config_path.clone()));
    let listener = rt
        .block_on(bind_loopback_listener(&host, port))
        .expect("Failed to bind localhost Web Console");
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let actual_url = format!("http://{host}:{bound_port}");
    let app_state = Arc::new(AppState::new(
        config_path.clone(),
        bound_port,
        daemon.clone(),
        rt.handle().clone(),
    ));
    let router = build_router(app_state);

    let (srv_stop_tx, mut srv_stop_rx) = tokio::sync::watch::channel(false);
    rt.spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = srv_stop_rx.changed().await;
            })
            .await;
    });

    // Coexistence guard: detect external winws-dpi-shield / winws2 across Session-0 boundaries
    // via 3 independent signals: Toolhelp32 process scan, fresh legacy telemetry (<=300s), and active ByeDPI loopback port.
    let running = query_running_engines();
    let external_kernel_active = running["winws2.exe"].as_array().is_some_and(|a| !a.is_empty())
        || running["winws.exe"].as_array().is_some_and(|a| !a.is_empty());
    let external_byedpi_active = running["ciadpi.exe"].as_array().is_some_and(|a| !a.is_empty())
        || (cfg.byedpi.enabled && is_local_port_listening(&cfg.byedpi.listen_host, cfg.byedpi.listen_port));
    let legacy_fresh = legacy_winws_fresh_engine(&cfg, 300).is_some();
    let external_active = external_kernel_active || legacy_fresh || external_byedpi_active;

    // Auto-start daemon only when explicitly requested OR when no external engine is already guarding the host
    let has_real_canary = cfg
        .canaries
        .iter()
        .any(|c| !c.host.trim().is_empty() && c.host.trim() != "203.0.113.10");
    let avail = detect_available_engines(&cfg, &root);
    let has_engine = avail["winws2"]["available"] == true
        || avail["winws"]["available"] == true
        || avail["byedpi"]["available"] == true;
    if cli.autostart_daemon {
        let _ = resolve_path(&root, &cfg.paths.state_dir);
        daemon.start(rt.handle());
    } else if external_active {
        daemon.set_standby_state(
            "COEXIST",
            "Coexistence mode: external winws/winws2 active (Web Console & live telemetry ready)",
        );
    } else if has_real_canary && has_engine && !cli.headless && (is_windows_admin() || !external_byedpi_active) {
        let _ = resolve_path(&root, &cfg.paths.state_dir);
        daemon.start(rt.handle());
    }

    if cli.open || cfg.web_ui.open_browser || (!cli.silent && !cli.headless) {
        tray::open_url(&actual_url);
    }

    #[cfg(windows)]
    if !cli.headless {
        let _ = tray::run_tray_loop(actual_url, config_path, daemon.clone(), rt.handle().clone());
        daemon.stop();
        let _ = srv_stop_tx.send(true);
        return;
    }

    println!("[zapret-forge-tray] Headless Web Console listening at {actual_url}");
    let _ = rt.block_on(tokio::signal::ctrl_c());
    daemon.stop();
    let _ = srv_stop_tx.send(true);
}
