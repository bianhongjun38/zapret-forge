//! Crash-proof multi-engine supervisor (winws2 -> winws -> ByeDPI -> SpoofDPI).
//! Includes 1-byte NTFS ACL readability guards, CREATE_NO_WINDOW spawning,
//! bounded 64KB stderr FORGE_ROTATE telemetry parsing, and Win32 elevation check.

use crate::config::{resolve_path, ForgeConfig};
use crate::probes::detect_physical_source_ip;
use crate::strategies::{
    compile_byedpi_args, compile_spoofdpi_args, compile_winws1_args, compile_winws2_args,
    Winws2CompileOpts,
};
use chrono::Local;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn forge_rotate_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"FORGE_ROTATE\s+host=(\S+)\s+from=(\d+)\s+to=(\d+)(?:\s+total=(\d+))?").unwrap()
    })
}

pub fn is_readable_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else { return false };
    let mut b = [0u8; 1];
    f.read(&mut b).is_ok()
}

pub fn is_windows_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn detect_available_engines(cfg: &ForgeConfig, root: &Path) -> Value {
    let w2_exe = resolve_path(root, &cfg.paths.winws2_exe);
    let w2_lua = resolve_path(root, &cfg.paths.winws2_lua_dir);
    let w1_exe = resolve_path(root, &cfg.paths.winws_exe);
    let bd_exe = resolve_path(root, &cfg.paths.ciadpi_exe);
    let sd_exe = resolve_path(root, &cfg.paths.spoofdpi_exe);

    let w2_lua_ok = is_readable_file(&w2_lua.join("zapret-lib.lua"))
        && is_readable_file(&w2_lua.join("zapret-antidpi.lua"));
    let w2_auto_ok = is_readable_file(&w2_lua.join("zapret-auto.lua"));
    let w2_drv_ok = w2_exe
        .parent()
        .map(|p| is_readable_file(&p.join("WinDivert.dll")) && is_readable_file(&p.join("WinDivert64.sys")))
        .unwrap_or(false);
    let w2_ok = is_readable_file(&w2_exe) && w2_lua_ok && w2_drv_ok;

    let w1_drv_ok = w1_exe
        .parent()
        .map(|p| is_readable_file(&p.join("WinDivert.dll")) && is_readable_file(&p.join("WinDivert64.sys")))
        .unwrap_or(false);
    let w1_ok = is_readable_file(&w1_exe) && w1_drv_ok;

    json!({
        "winws2": {
            "available": w2_ok,
            "circular_ready": w2_ok && w2_auto_ok,
            "exe": w2_exe.to_string_lossy(),
            "exe_readable": is_readable_file(&w2_exe),
            "driver_readable": w2_drv_ok,
            "lua_readable": w2_lua_ok,
            "auto_lua_readable": w2_auto_ok,
        },
        "winws": {
            "available": w1_ok,
            "exe": w1_exe.to_string_lossy(),
            "driver_readable": w1_drv_ok,
        },
        "byedpi": {
            "available": is_readable_file(&bd_exe),
            "exe": bd_exe.to_string_lossy(),
        },
        "spoofdpi": {
            "available": is_readable_file(&sd_exe),
            "exe": sd_exe.to_string_lossy(),
        },
    })
}

pub fn resolve_primary_engine(cfg: &ForgeConfig, root: &Path) -> &'static str {
    let avail = detect_available_engines(cfg, root);
    let w2 = avail["winws2"]["available"] == true;
    let w1 = avail["winws"]["available"] == true;
    match cfg.engine.to_ascii_lowercase().as_str() {
        "winws2" => {
            if w2 { "winws2" } else if cfg.watchdog.auto_fallback_to_winws && w1 { "winws" } else { "byedpi" }
        }
        "winws" => if w1 { "winws" } else { "byedpi" },
        "byedpi" => "byedpi",
        _ => if w2 { "winws2" } else if w1 { "winws" } else { "byedpi" },
    }
}

pub fn stop_image(image_name: &str) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/F", "/IM", image_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
    #[cfg(not(windows))]
    {
        let _ = image_name;
    }
}

pub fn query_running_engines() -> Value {
    let mut found: HashMap<&str, Vec<Value>> = HashMap::from([
        ("winws2.exe", Vec::new()),
        ("winws.exe", Vec::new()),
        ("ciadpi.exe", Vec::new()),
        ("spoofdpi.exe", Vec::new()),
    ]);
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let end = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    let img = String::from_utf16_lossy(&pe.szExeFile[..end]).to_ascii_lowercase();
                    if let Some(list) = found.get_mut(img.as_str()) {
                        list.push(json!({"pid": pe.th32ProcessID, "mem": ""}));
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }
    json!(found)
}

pub fn is_local_port_listening(host: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let ip: std::net::IpAddr = match host.trim() {
        "" | "localhost" | "127.0.0.1" => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        "::1" => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        other => match other.parse::<std::net::IpAddr>() {
            Ok(addr) if addr.is_loopback() => addr,
            _ => return false,
        },
    };
    let sa = std::net::SocketAddr::new(ip, port);
    std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(150)).is_ok()
}

pub struct EngineSupervisor {
    pub cfg: ForgeConfig,
    pub root: PathBuf,
    pub primary_proc: Option<Child>,
    pub primary_engine: String,
    pub byedpi_proc: Option<Child>,
    pub spoofdpi_proc: Option<Child>,
    pub stderr_path: PathBuf,
    stderr_offset: u64,
    pub rotation_events: Vec<Value>,
}

impl EngineSupervisor {
    pub fn new(cfg: ForgeConfig, root: PathBuf) -> Self {
        let log_dir = resolve_path(&root, &cfg.paths.log_dir);
        let _ = fs::create_dir_all(&log_dir);
        Self {
            stderr_path: log_dir.join("engine-stderr.log"),
            cfg,
            root,
            primary_proc: None,
            primary_engine: String::new(),
            byedpi_proc: None,
            spoofdpi_proc: None,
            stderr_offset: 0,
            rotation_events: Vec::new(),
        }
    }

    pub fn stop_primary(&mut self) {
        if let Some(mut c) = self.primary_proc.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        stop_image("winws2.exe");
        stop_image("winws.exe");
    }

    pub fn stop_all(&mut self) {
        self.stop_primary();
        if let Some(mut c) = self.byedpi_proc.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(mut c) = self.spoofdpi_proc.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        stop_image("ciadpi.exe");
        stop_image("spoofdpi.exe");
    }

    pub fn start_primary(&mut self, override_strategy_id: Option<&str>, ttl_override: Option<u32>) -> (String, bool, String) {
        self.stop_primary();
        let engine = resolve_primary_engine(&self.cfg, &self.root);
        let mut candidates = vec![engine];
        if engine == "winws2" && self.cfg.watchdog.auto_fallback_to_winws {
            candidates.push("winws");
        }
        let mut last_err = String::new();

        for eng in candidates {
            if eng == "byedpi" {
                self.primary_engine = "byedpi-only".into();
                return ("byedpi-only".into(), true, "Running in user-space ByeDPI-only mode".into());
            }
            let launch: Result<(PathBuf, Vec<String>), String> = if eng == "winws2" {
                let exe = resolve_path(&self.root, &self.cfg.paths.winws2_exe);
                compile_winws2_args(
                    &self.cfg,
                    &self.root,
                    &Winws2CompileOpts {
                        override_strategy_id,
                        ttl_override,
                        require_auto_lua: true,
                        ..Default::default()
                    },
                )
                .map(|a| (exe, a))
            } else {
                let exe = resolve_path(&self.root, &self.cfg.paths.winws_exe);
                compile_winws1_args(&self.cfg, &self.root, override_strategy_id, false).map(|a| (exe, a))
            };

            let (exe, args) = match launch {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("{eng} compile error: {e}");
                    continue;
                }
            };
            if !is_readable_file(&exe) {
                last_err = format!("{eng} binary unreadable (ACL or missing)");
                continue;
            }
            let Ok(stderr_f) = OpenOptions::new().create(true).write(true).truncate(true).open(&self.stderr_path) else {
                last_err = "Failed to open engine stderr log".into();
                continue;
            };
            self.stderr_offset = 0;

            let mut cmd = Command::new(&exe);
            cmd.args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::from(stderr_f));
            if let Some(p) = exe.parent() {
                cmd.current_dir(p);
            }
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);

            match cmd.spawn() {
                Ok(mut child) => {
                    std::thread::sleep(Duration::from_millis(800));
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            let tail = self.read_stderr_tail(280);
                            last_err = format!("{eng} exited immediately ({status}): {tail}");
                            continue;
                        }
                        _ => {
                            let pid = child.id();
                            self.primary_proc = Some(child);
                            self.primary_engine = eng.into();
                            return (eng.into(), true, format!("Started {eng} pid={pid}"));
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("{eng} spawn error: {e}");
                    continue;
                }
            }
        }
        self.primary_engine = "failed".into();
        ("failed".into(), false, last_err)
    }

    pub fn start_byedpi(&mut self) -> (bool, String) {
        if !self.cfg.byedpi.enabled {
            return (false, "byedpi disabled".into());
        }
        let exe = resolve_path(&self.root, &self.cfg.paths.ciadpi_exe);
        if !is_readable_file(&exe) {
            return (false, "ciadpi unreadable or missing".into());
        }
        stop_image("ciadpi.exe");
        let src_ip = detect_physical_source_ip();
        let args = compile_byedpi_args(&self.cfg, None, src_ip.as_deref());
        let mut cmd = Command::new(&exe);
        cmd.args(&args).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(p) = exe.parent() {
            cmd.current_dir(p);
        }
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        match cmd.spawn() {
            Ok(mut child) => {
                std::thread::sleep(Duration::from_millis(350));
                if let Ok(Some(st)) = child.try_wait() {
                    return (false, format!("ciadpi exited ({st})"));
                }
                let pid = child.id();
                self.byedpi_proc = Some(child);
                (true, format!("ciadpi pid={pid}"))
            }
            Err(e) => (false, format!("ciadpi error: {e}")),
        }
    }

    pub fn start_spoofdpi(&mut self) -> (bool, String) {
        if !self.cfg.spoofdpi.enabled {
            return (false, "spoofdpi disabled".into());
        }
        let exe = resolve_path(&self.root, &self.cfg.paths.spoofdpi_exe);
        if !is_readable_file(&exe) {
            return (false, "spoofdpi unreadable or missing".into());
        }
        stop_image("spoofdpi.exe");
        let args = compile_spoofdpi_args(&self.cfg);
        let mut cmd = Command::new(&exe);
        cmd.args(&args).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(p) = exe.parent() {
            cmd.current_dir(p);
        }
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        match cmd.spawn() {
            Ok(mut child) => {
                std::thread::sleep(Duration::from_millis(350));
                if let Ok(Some(st)) = child.try_wait() {
                    return (false, format!("spoofdpi exited ({st})"));
                }
                let pid = child.id();
                self.spoofdpi_proc = Some(child);
                (true, format!("spoofdpi pid={pid}"))
            }
            Err(e) => (false, format!("spoofdpi error: {e}")),
        }
    }

    pub fn is_primary_alive(&mut self) -> bool {
        if self.primary_engine == "byedpi-only" {
            return self.is_byedpi_alive();
        }
        self.primary_proc
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
    }

    pub fn is_byedpi_alive(&mut self) -> bool {
        self.byedpi_proc
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
    }

    pub fn read_stderr_tail(&self, limit: usize) -> String {
        let Ok(mut f) = File::open(&self.stderr_path) else { return String::new() };
        let Ok(meta) = f.metadata() else { return String::new() };
        let size = meta.len();
        if size > limit as u64 {
            let _ = f.seek(SeekFrom::Start(size - limit as u64));
        }
        let mut buf = vec![0u8; limit];
        let n = f.read(&mut buf).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).trim().to_string()
    }

    pub fn poll_kernel_rotations(&mut self) -> Vec<Value> {
        let Ok(mut f) = File::open(&self.stderr_path) else { return Vec::new() };
        let Ok(meta) = f.metadata() else { return Vec::new() };
        let size = meta.len();
        if size < self.stderr_offset {
            self.stderr_offset = 0;
        }
        if size - self.stderr_offset > 65536 {
            self.stderr_offset = size - 65536;
        }
        if f.seek(SeekFrom::Start(self.stderr_offset)).is_err() {
            return Vec::new();
        }
        let mut buf = vec![0u8; 65536];
        let n = f.read(&mut buf).unwrap_or(0);
        self.stderr_offset += n as u64;

        let text = String::from_utf8_lossy(&buf[..n]);
        let mut new_ev = Vec::new();
        for line in text.lines() {
            if let Some(caps) = forge_rotate_re().captures(line) {
                let ev = json!({
                    "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    "host": &caps[1],
                    "from": caps[2].parse::<u32>().unwrap_or(0),
                    "to": caps[3].parse::<u32>().unwrap_or(0),
                    "total": caps.get(4).and_then(|m| m.as_str().parse::<u32>().ok()).unwrap_or(0),
                });
                new_ev.push(ev.clone());
                self.rotation_events.push(ev);
            }
        }
        if self.rotation_events.len() > 50 {
            let keep_from = self.rotation_events.len() - 50;
            self.rotation_events.drain(0..keep_from);
        }
        new_ev
    }
}
