//! Configuration schema, strict security validation, PID+TID atomic JSON writes & snapshots.

use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

pub const SCHEMA_VERSION: u32 = 1;

fn port_spec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$").unwrap())
}

fn out_range_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[+-]?[dns]\d+(?:[<>][dns]\d+)?$").unwrap())
}

fn proc_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").unwrap())
}

fn set_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,48}$").unwrap())
}

fn snap_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]+$").unwrap())
}

pub fn has_unsafe_header_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_whitespace())
}

pub fn has_unsafe_arg_chars(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0' | ';' | '&' | '|' | '`' | '$'))
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host.trim().to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForgeConfig {
    pub schema_version: u32,
    pub engine: String,
    pub wf_priority: u32,
    pub circular_enabled: bool,
    pub circular: CircularConfig,
    pub active_strategy: String,
    pub fallback_strategies: Vec<String>,
    pub paths: PathsConfig,
    pub process_filter: ProcessFilterConfig,
    pub sets: Vec<TargetSet>,
    pub canaries: Vec<CanaryTarget>,
    pub byedpi: ByeDpiConfig,
    pub crlf_bridge: CrlfBridgeConfig,
    pub legacy_winws: LegacyWinwsConfig,
    pub spoofdpi: SpoofDpiConfig,
    pub cf_pool: CfPoolConfig,
    pub watchdog: WatchdogConfig,
    pub web_ui: WebUiConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CircularConfig {
    pub fails: u32,
    pub time: u32,
    pub retrans: u32,
    pub inseq: u32,
    pub maxseq: u32,
    pub reset: bool,
    pub strategies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PathsConfig {
    pub winws2_exe: String,
    pub winws2_lua_dir: String,
    pub winws_exe: String,
    pub ciadpi_exe: String,
    pub spoofdpi_exe: String,
    pub forge_lua_dir: String,
    pub exclude_ipset: String,
    pub state_dir: String,
    pub log_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessFilterConfig {
    pub enabled: bool,
    pub applist_file: String,
    pub processes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetSet {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub protocol: String,
    pub transport: String,
    pub ports: String,
    pub ipset_file: String,
    pub hostlist_file: String,
    pub strategy_mode: String,
    pub strategy_id: String,
    pub circular_strategies: Vec<String>,
    pub use_applist: bool,
    pub out_range: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryTarget {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub probe_mode: String,
    pub sni: String,
    pub expected_cert_sha256: String,
    pub http_host: String,
    pub http_path: String,
    pub ws_upgrade: bool,
    pub prepend_crlf: bool,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ByeDpiConfig {
    pub enabled: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub tls_only: bool,
    pub extra_args: Vec<String>,
    pub probe_target_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CrlfBridgeConfig {
    pub enabled: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub bind_physical: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LegacyWinwsConfig {
    pub status_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SpoofDpiConfig {
    pub enabled: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub chunk_size: u32,
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CfPoolConfig {
    pub pool_file: String,
    pub ranges_file: String,
    pub ws_port: u16,
    pub ws_host: String,
    pub ws_path: String,
    pub canary_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogConfig {
    pub check_interval_sec: u64,
    pub cooldown_check_interval_sec: u64,
    pub telemetry_flush_sec: u64,
    pub fail_threshold: u32,
    pub rotate_cooldown_sec: u64,
    pub primary_retry_rounds: u32,
    pub network_reprobe_on_change: bool,
    pub auto_fallback_to_winws: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebUiConfig {
    pub host: String,
    pub port: u16,
    pub open_browser: bool,
}

impl Default for CircularConfig {
    fn default() -> Self {
        Self {
            fails: 2,
            time: 60,
            retrans: 2,
            inseq: 4096,
            maxseq: 32768,
            reset: true,
            strategies: vec![
                "campus_syndata_badseq".into(),
                "flowseal_fakedsplit_ts".into(),
                "zapret2_tls_clone_seq".into(),
                "campus_badsum_disorder".into(),
            ],
        }
    }
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            winws2_exe: "bin/zapret2/winws2.exe".into(),
            winws2_lua_dir: "bin/zapret2/lua".into(),
            winws_exe: "bin/zapret/winws.exe".into(),
            ciadpi_exe: "bin/byedpi/ciadpi.exe".into(),
            spoofdpi_exe: "bin/spoofdpi/spoofdpi.exe".into(),
            forge_lua_dir: "lua".into(),
            exclude_ipset: "config/lists/exclude-private.txt".into(),
            state_dir: "state".into(),
            log_dir: "logs".into(),
        }
    }
}

impl Default for ProcessFilterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            applist_file: "state/lists/applist.txt".into(),
            processes: vec![
                "verge-mihomo.exe".into(),
                "mihomo.exe".into(),
                "sing-box.exe".into(),
                "xray.exe".into(),
            ],
        }
    }
}

impl Default for TargetSet {
    fn default() -> Self {
        Self {
            id: "primary-tls".into(),
            name: "Primary TLS Nodes".into(),
            enabled: true,
            protocol: "tls".into(),
            transport: "tcp".into(),
            ports: "443".into(),
            ipset_file: String::new(),
            hostlist_file: String::new(),
            strategy_mode: "single".into(),
            strategy_id: "campus_syndata_badseq".into(),
            circular_strategies: Vec::new(),
            use_applist: false,
            out_range: "-d10".into(),
        }
    }
}

impl Default for CanaryTarget {
    fn default() -> Self {
        Self {
            id: "primary-node".into(),
            name: "Primary Proxy Node".into(),
            host: "203.0.113.10".into(),
            port: 443,
            probe_mode: "tls".into(),
            sni: "example.com".into(),
            expected_cert_sha256: String::new(),
            http_host: String::new(),
            http_path: "/".into(),
            ws_upgrade: false,
            prepend_crlf: false,
            required: true,
        }
    }
}

impl Default for ByeDpiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_host: "127.0.0.1".into(),
            listen_port: 13100,
            tls_only: false,
            extra_args: vec!["-o1".into(), "-s1".into(), "-f-1".into(), "-r1+s".into(), "-An".into()],
            probe_target_id: "primary-node".into(),
        }
    }
}

impl Default for CrlfBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_host: "127.0.0.1".into(),
            listen_port: 18880,
            bind_physical: true,
        }
    }
}

impl Default for SpoofDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_host: "127.0.0.1".into(),
            listen_port: 1089,
            chunk_size: 1,
            extra_args: vec!["--enable-doh=false".into()],
        }
    }
}

impl Default for CfPoolConfig {
    fn default() -> Self {
        Self {
            pool_file: "state/cf-pool.json".into(),
            ranges_file: "config/cf-official-ranges.txt".into(),
            ws_port: 8880,
            ws_host: String::new(),
            ws_path: "/".into(),
            canary_count: 3,
        }
    }
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            check_interval_sec: 25,
            cooldown_check_interval_sec: 90,
            telemetry_flush_sec: 180,
            fail_threshold: 2,
            rotate_cooldown_sec: 30,
            primary_retry_rounds: 20,
            network_reprobe_on_change: true,
            auto_fallback_to_winws: true,
        }
    }
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 17890,
            open_browser: false,
        }
    }
}

impl Default for ForgeConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            engine: "auto".into(),
            wf_priority: 1500,
            circular_enabled: true,
            circular: CircularConfig::default(),
            active_strategy: "campus_syndata_badseq".into(),
            fallback_strategies: vec![
                "campus_syndata_badseq".into(),
                "flowseal_fakedsplit_ts".into(),
                "zapret2_tls_clone_seq".into(),
                "campus_badsum_disorder".into(),
                "flowseal_hostfake_alt".into(),
                "campus_ttl_multisplit".into(),
                "zapret2_oob_urgent".into(),
            ],
            paths: PathsConfig::default(),
            process_filter: ProcessFilterConfig::default(),
            sets: vec![
                TargetSet {
                    id: "primary-tls".into(),
                    name: "Primary TLS / AnyTLS / Reality Nodes".into(),
                    enabled: true,
                    protocol: "tls".into(),
                    transport: "tcp".into(),
                    ports: "443,8443,2053,2083,2087,2096".into(),
                    ipset_file: "state/lists/targets-tls.txt".into(),
                    hostlist_file: String::new(),
                    strategy_mode: "circular".into(),
                    strategy_id: "campus_syndata_badseq".into(),
                    circular_strategies: vec![
                        "campus_syndata_badseq".into(),
                        "flowseal_fakedsplit_ts".into(),
                        "zapret2_tls_clone_seq".into(),
                        "campus_badsum_disorder".into(),
                    ],
                    use_applist: false,
                    out_range: "-d10".into(),
                },
                TargetSet {
                    id: "non-tls-tcp".into(),
                    name: "Non-TLS TCP (SS / SS-2022 / VMess / Mieru / Plain WS)".into(),
                    enabled: true,
                    protocol: "mixed".into(),
                    transport: "tcp".into(),
                    ports: "80,8080,8880,2052,2082,2086,2095".into(),
                    ipset_file: "state/lists/targets-nontls.txt".into(),
                    hostlist_file: String::new(),
                    strategy_mode: "single".into(),
                    strategy_id: "allproto_syndata_multisplit".into(),
                    circular_strategies: vec![
                        "allproto_syndata_multisplit".into(),
                        "allproto_fakedsplit_ts".into(),
                    ],
                    use_applist: false,
                    out_range: "-d8".into(),
                },
                TargetSet {
                    id: "udp-quic".into(),
                    name: "UDP / QUIC / Hysteria2 / TUIC (L7 UDP-DPI Networks Only)".into(),
                    enabled: false,
                    protocol: "quic".into(),
                    transport: "udp".into(),
                    ports: "443".into(),
                    ipset_file: "state/lists/targets-udp.txt".into(),
                    hostlist_file: String::new(),
                    strategy_mode: "single".into(),
                    strategy_id: "flowseal_quic_v2_decoy".into(),
                    circular_strategies: Vec::new(),
                    use_applist: false,
                    out_range: "-n4".into(),
                },
            ],
            canaries: vec![CanaryTarget::default()],
            byedpi: ByeDpiConfig::default(),
            crlf_bridge: CrlfBridgeConfig::default(),
            legacy_winws: LegacyWinwsConfig::default(),
            spoofdpi: SpoofDpiConfig::default(),
            cf_pool: CfPoolConfig::default(),
            watchdog: WatchdogConfig::default(),
            web_ui: WebUiConfig::default(),
        }
    }
}

pub fn resolve_path(root: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    }
}

pub fn resolve_confined_path(root: &Path, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty".into());
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(format!("Absolute path not permitted here: {trimmed}"));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(format!("Path traversal blocked outside workspace: {trimmed}"));
        }
    }
    Ok(root.join(p))
}

pub fn project_root_from_config(config_path: &Path) -> PathBuf {
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    if parent
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("config"))
        .unwrap_or(false)
    {
        parent.parent().unwrap_or(parent).to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

pub fn load_config(config_path: &Path) -> Result<(ForgeConfig, PathBuf), String> {
    let root = project_root_from_config(config_path);
    if !config_path.exists() {
        return Ok((ForgeConfig::default(), root));
    }
    let raw = fs::read_to_string(config_path).map_err(|e| format!("Failed reading config: {e}"))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let cfg: ForgeConfig = serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON config: {e}"))?;
    Ok((cfg, root))
}

fn validate_port_spec(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() || !port_spec_re().is_match(s) {
        return false;
    }
    for tok in s.split(',') {
        if let Some((a, b)) = tok.split_once('-') {
            let Ok(pa) = a.parse::<u32>() else { return false };
            let Ok(pb) = b.parse::<u32>() else { return false };
            if !(1..=65535).contains(&pa) || !(1..=65535).contains(&pb) || pa > pb {
                return false;
            }
        } else {
            let Ok(p) = tok.parse::<u32>() else { return false };
            if !(1..=65535).contains(&p) {
                return false;
            }
        }
    }
    true
}

pub fn validate_config(cfg: &ForgeConfig, root: Option<&Path>) -> Vec<String> {
    let mut errs = Vec::new();
    if !matches!(cfg.engine.as_str(), "auto" | "winws2" | "winws" | "byedpi") {
        errs.push(format!("Invalid engine: {}", cfg.engine));
    }
    if cfg.wf_priority > 30000 {
        errs.push("wf_priority must be in [0, 30000]".into());
    }
    for (label, host, port) in [
        ("byedpi", cfg.byedpi.listen_host.as_str(), cfg.byedpi.listen_port),
        ("crlf_bridge", cfg.crlf_bridge.listen_host.as_str(), cfg.crlf_bridge.listen_port),
        ("spoofdpi", cfg.spoofdpi.listen_host.as_str(), cfg.spoofdpi.listen_port),
        ("web_ui", cfg.web_ui.host.as_str(), cfg.web_ui.port),
    ] {
        if !is_loopback_host(host) {
            errs.push(format!("{label}.listen_host must be loopback (got {host})"));
        }
        if port == 0 {
            errs.push(format!("{label}.port must be in 1..=65535"));
        }
    }
    for arg in cfg.byedpi.extra_args.iter().chain(cfg.spoofdpi.extra_args.iter()) {
        if has_unsafe_arg_chars(arg) {
            errs.push(format!("extra_args contains unsafe token: {arg}"));
        }
    }
    if !cfg.process_filter.applist_file.trim().is_empty() {
        let base = root.unwrap_or_else(|| Path::new("."));
        if let Err(e) = resolve_confined_path(base, &cfg.process_filter.applist_file) {
            errs.push(format!("process_filter.applist_file: {e}"));
        }
    }
    for pname in &cfg.process_filter.processes {
        if !proc_name_re().is_match(pname.trim()) {
            errs.push(format!("Invalid process name: {pname}"));
        }
    }
    if cfg.sets.is_empty() {
        errs.push("sets must be non-empty".into());
    } else {
        let mut seen = HashSet::new();
        for s in &cfg.sets {
            let sid = s.id.trim();
            if !set_id_re().is_match(sid) {
                errs.push(format!("Invalid set id: {sid}"));
            } else if !seen.insert(sid.to_string()) {
                errs.push(format!("Duplicate set id: {sid}"));
            }
            if !matches!(s.protocol.as_str(), "tls" | "http" | "unknown" | "mixed" | "quic") {
                errs.push(format!("Set {sid}: invalid protocol {}", s.protocol));
            }
            if !matches!(s.transport.as_str(), "tcp" | "udp") {
                errs.push(format!("Set {sid}: invalid transport {}", s.transport));
            }
            if !matches!(s.strategy_mode.as_str(), "circular" | "single") {
                errs.push(format!("Set {sid}: invalid strategy_mode {}", s.strategy_mode));
            }
            if !validate_port_spec(&s.ports) {
                errs.push(format!("Set {sid}: invalid ports {}", s.ports));
            }
            if !s.out_range.trim().is_empty() && !out_range_re().is_match(s.out_range.trim()) {
                errs.push(format!("Set {sid}: invalid out_range {}", s.out_range));
            }
            let base = root.unwrap_or_else(|| Path::new("."));
            for (k, raw_p) in [("ipset_file", &s.ipset_file), ("hostlist_file", &s.hostlist_file)] {
                if !raw_p.trim().is_empty() {
                    if let Err(e) = resolve_confined_path(base, raw_p) {
                        errs.push(format!("Set {sid}.{k}: {e}"));
                    }
                }
            }
        }
    }
    for (idx, c) in cfg.canaries.iter().enumerate() {
        if !matches!(c.probe_mode.as_str(), "tls" | "http" | "tcp") {
            errs.push(format!("Canary #{idx}: invalid probe_mode {}", c.probe_mode));
        }
        if c.port == 0 {
            errs.push(format!("Canary #{idx}: invalid port 0"));
        }
        for (fk, fv) in [
            ("host", &c.host),
            ("sni", &c.sni),
            ("http_host", &c.http_host),
            ("http_path", &c.http_path),
        ] {
            if !fv.is_empty() && has_unsafe_header_chars(fv) {
                errs.push(format!("Canary #{idx}.{fk}: forbidden header/control char"));
            }
        }
    }
    errs
}

pub fn atomic_write_json<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    }
    let body = serde_json::to_string_pretty(data).map_err(|e| format!("serialize failed: {e}"))? + "\n";
    let pid = std::process::id();
    let tid = format!("{:?}", std::thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let fname = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "data.json".into());
    let tmp = path.with_file_name(format!("{fname}.{pid}.{tid}.tmp"));
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write tmp failed: {e}"))?;

    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 4 => {
                // On Windows, destination existing can fail rename; try remove+rename safely under retry
                let _ = fs::remove_file(path);
                if fs::rename(&tmp, path).is_ok() {
                    return Ok(());
                }
                let _ = e;
                std::thread::sleep(Duration::from_millis(25 * (1 << attempt)));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(format!("atomic replace failed: {e}"));
            }
        }
    }
    Ok(())
}

pub fn snapshots_dir(cfg: &ForgeConfig, root: &Path) -> PathBuf {
    resolve_path(root, &cfg.paths.state_dir).join("snapshots")
}

pub fn save_snapshot(cfg: &ForgeConfig, root: &Path, reason: &str) -> Result<Value, String> {
    let sdir = snapshots_dir(cfg, root);
    fs::create_dir_all(&sdir).map_err(|e| format!("create snapshots dir: {e}"))?;
    let now = Local::now();
    let safe_reason: String = reason
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' })
        .take(32)
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let suffix = if safe_reason.is_empty() { "snapshot".to_string() } else { safe_reason };
    let snap_id = format!("{}-{suffix}", now.format("%Y%m%d-%H%M%S"));
    let snap_file = sdir.join(format!("{snap_id}.json"));
    let created_at = now.format("%Y-%m-%dT%H:%M:%S").to_string();
    let record = serde_json::json!({
        "id": snap_id,
        "created_at": created_at,
        "reason": reason,
        "config": cfg,
    });
    atomic_write_json(&snap_file, &record)?;

    // Keep newest 30 snapshots
    if let Ok(entries) = fs::read_dir(&sdir) {
        let mut files: Vec<(PathBuf, std::time::SystemTime)> = entries
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            .filter_map(|e| e.metadata().ok().and_then(|m| m.modified().ok()).map(|t| (e.path(), t)))
            .collect();
        files.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (old, _) in files.into_iter().skip(30) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(serde_json::json!({
        "id": snap_id,
        "created_at": created_at,
        "reason": reason,
        "path": snap_file.to_string_lossy(),
    }))
}

pub fn list_snapshots(cfg: &ForgeConfig, root: &Path) -> Vec<Value> {
    let sdir = snapshots_dir(cfg, root);
    let Ok(entries) = fs::read_dir(&sdir) else { return Vec::new() };
    let mut files: Vec<(PathBuf, std::time::SystemTime)> = entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .filter_map(|e| e.metadata().ok().and_then(|m| m.modified().ok()).map(|t| (e.path(), t)))
        .collect();
    files.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut out = Vec::new();
    for (p, _) in files {
        if let Ok(txt) = fs::read_to_string(&p) {
            if let Ok(data) = serde_json::from_str::<Value>(&txt) {
                out.push(serde_json::json!({
                    "id": data.get("id").and_then(|v| v.as_str()).unwrap_or_default(),
                    "created_at": data.get("created_at").and_then(|v| v.as_str()).unwrap_or_default(),
                    "reason": data.get("reason").and_then(|v| v.as_str()).unwrap_or_default(),
                    "active_strategy": data.pointer("/config/active_strategy").and_then(|v| v.as_str()).unwrap_or_default(),
                    "circular_enabled": data.pointer("/config/circular_enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                }));
            }
        }
    }
    out
}

pub fn save_config(cfg: &ForgeConfig, config_path: &Path, snapshot_reason: Option<&str>) -> Result<Option<Value>, String> {
    let root = project_root_from_config(config_path);
    let errs = validate_config(cfg, Some(&root));
    if !errs.is_empty() {
        return Err(format!("Invalid configuration: {}", errs.join("; ")));
    }
    let mut snap = None;
    if let Some(reason) = snapshot_reason {
        if config_path.exists() {
            if let Ok((prev, _)) = load_config(config_path) {
                snap = save_snapshot(&prev, &root, reason).ok();
            }
        }
    }
    atomic_write_json(config_path, cfg)?;
    Ok(snap)
}

pub fn rollback_snapshot(config_path: &Path, snapshot_id: &str) -> Result<ForgeConfig, String> {
    if !snap_id_re().is_match(snapshot_id) {
        return Err(format!("Invalid snapshot id: {snapshot_id}"));
    }
    let (cur_cfg, root) = load_config(config_path)?;
    let snap_file = snapshots_dir(&cur_cfg, &root).join(format!("{snapshot_id}.json"));
    if !snap_file.exists() {
        return Err(format!("Snapshot not found: {snapshot_id}"));
    }
    let raw = fs::read_to_string(&snap_file).map_err(|e| format!("read snapshot: {e}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| format!("parse snapshot: {e}"))?;
    let restored: ForgeConfig = serde_json::from_value(
        val.get("config").cloned().ok_or_else(|| "Snapshot missing config field".to_string())?,
    )
    .map_err(|e| format!("decode snapshot config: {e}"))?;
    let reason = format!("pre-rollback-{}", &snapshot_id[..snapshot_id.len().min(15)]);
    save_config(&restored, config_path, Some(&reason))?;
    Ok(restored)
}

pub fn ensure_applist_file(cfg: &ForgeConfig, root: &Path) -> Option<PathBuf> {
    if !cfg.process_filter.enabled {
        return None;
    }
    let procs: Vec<&str> = cfg
        .process_filter
        .processes
        .iter()
        .map(|s| s.trim())
        .filter(|s| proc_name_re().is_match(s))
        .collect();
    if procs.is_empty() {
        return None;
    }
    let target = resolve_confined_path(root, &cfg.process_filter.applist_file).ok()?;
    let content = format!("{}\n", procs.join("\n"));
    if fs::read_to_string(&target).ok().as_deref() == Some(&content) {
        return Some(target);
    }
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&target, content.as_bytes());
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_valid_and_injection_blocked() {
        let def = ForgeConfig::default();
        assert!(validate_config(&def, None).is_empty());

        let mut bad = def;
        bad.byedpi.listen_host = "0.0.0.0".into();
        bad.sets[0].ports = "443;calc".into();
        bad.sets[0].out_range = "-d10 --evil".into();
        bad.sets[0].ipset_file = "../../etc/passwd".into();
        bad.canaries[0].http_host = "evil.com\r\nX-Injected: 1".into();
        let errs = validate_config(&bad, None).join(" | ");
        assert!(errs.contains("loopback"));
        assert!(errs.contains("ports"));
        assert!(errs.contains("out_range"));
        assert!(errs.contains("Path traversal"));
        assert!(errs.contains("forbidden"));
    }
}
