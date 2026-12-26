//! Silent Native Windows System Tray UI (zero black console window, dynamic status shield icon,
//! real-time strategy switching, daemon start/stop, CRLF bridge toggle, autostart & UAC helper).

#[cfg(windows)]
mod win_tray {
    use crate::config::{load_config, save_config};
    use crate::engines::is_windows_admin;
    use crate::strategies::strategy_vault;
    use crate::watchdog::DaemonController;
    use std::collections::HashMap;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::{CreateMutexW, CREATE_NO_WINDOW};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, KillTimer, PostQuitMessage, SetTimer, TranslateMessage, MSG,
        SW_SHOWNORMAL, WM_TIMER,
    };

    const AUTOSTART_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const AUTOSTART_REG_NAME: &str = "ZapretForgeTray";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open_url(url: &str) {
        let op = wide("open");
        let target = wide(url);
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }

    pub fn restart_as_admin() {
        let Ok(exe) = std::env::current_exe() else { return };
        let op = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let params = wide("--open");
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }

    pub struct SingleInstanceGuard(HANDLE);

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0); }
            }
        }
    }

    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let name = wide("Local\\ZapretForgeTraySingleInstance");
        unsafe {
            let h = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if h.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                return None;
            }
            Some(SingleInstanceGuard(h))
        }
    }

    fn is_autostart_enabled() -> bool {
        Command::new("reg")
            .args(["query", AUTOSTART_REG_KEY, "/v", AUTOSTART_REG_NAME])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn set_autostart(enable: bool) {
        if enable {
            if let Ok(exe) = std::env::current_exe() {
                let val = format!("\"{}\" --silent", exe.to_string_lossy());
                let _ = Command::new("reg")
                    .args(["add", AUTOSTART_REG_KEY, "/v", AUTOSTART_REG_NAME, "/t", "REG_SZ", "/d", &val, "/f"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        } else {
            let _ = Command::new("reg")
                .args(["delete", AUTOSTART_REG_KEY, "/v", AUTOSTART_REG_NAME, "/f"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }

    /// Generate crisp 32x32 RGBA shield icon programmatically (zero external .ico needed).
    fn make_shield_icon(tone: &str) -> Option<Icon> {
        let (r0, g0, b0) = match tone {
            "HEALTHY" => (16u8, 185u8, 129u8),              // Emerald
            "COEXIST" => (20u8, 184u8, 166u8),              // Teal (Coexistence Active)
            "DEGRADED" | "SYN_COOLDOWN" => (245u8, 158u8, 11u8), // Amber
            "ERROR" => (239u8, 68u8, 68u8),                 // Rose
            _ => (56u8, 189u8, 248u8),                      // Sky Accent (Standby)
        };
        let mut rgba = vec![0u8; 32 * 32 * 4];
        for y in 0..32i32 {
            for x in 0..32i32 {
                let idx = ((y * 32 + x) * 4) as usize;
                let dx = (x - 16).abs() as f32;
                let top_ok = (3..=28).contains(&y);
                let max_half = if y < 16 { 12.0 } else { (12.0 * (1.0 - (y - 16) as f32 / 14.0)).max(0.0) };
                if top_ok && dx <= max_half {
                    let border = dx >= max_half - 1.7 || y <= 4 || y >= 27;
                    let core = dx <= 4.5 && (11..=19).contains(&y);
                    let (r, g, b) = if border {
                        (255, 255, 255)
                    } else if core {
                        (15, 23, 42)
                    } else {
                        (r0, g0, b0)
                    };
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
                    rgba[idx + 3] = 255;
                }
            }
        }
        Icon::from_rgba(rgba, 32, 32).ok()
    }

    pub fn run_tray_loop(
        ui_url: String,
        config_path: PathBuf,
        daemon: Arc<DaemonController>,
        rt: tokio::runtime::Handle,
    ) -> Result<(), String> {
        let menu = Menu::new();
        let admin = is_windows_admin();
        let status_item = MenuItem::new(
            format!("zapret-forge v{} ({})", env!("CARGO_PKG_VERSION"), if admin { "管理员" } else { "普通权限" }),
            false,
            None,
        );
        let open_item = MenuItem::new("打开实时管理控制台 (Web UI)", true, None);
        let toggle_daemon_item = MenuItem::new(
            if daemon.is_running() { "停止后台抗 DPI 守护" } else { "启动后台抗 DPI 守护" },
            true,
            None,
        );
        let reload_item = MenuItem::new("热重载引擎配置", true, None);

        // Real-time strategy switcher submenu
        let strat_sub = Submenu::new("快速切换抗 DPI 策略", true);
        let mut strat_map: HashMap<tray_icon::menu::MenuId, String> = HashMap::new();
        for spec in strategy_vault() {
            if spec.transport == "tcp" {
                let mi = MenuItem::new(format!("[{}] {}", spec.origin, spec.name), true, None);
                strat_map.insert(mi.id().clone(), spec.id.to_string());
                let _ = strat_sub.append(&mi);
            }
        }

        let (init_circ, init_bridge) = load_config(&config_path)
            .map(|(c, _)| (c.circular_enabled, c.crlf_bridge.enabled))
            .unwrap_or((true, false));
        let circ_chk = CheckMenuItem::new("启用 winws2 内核级 circular 自动轮换", true, init_circ, None);
        let bridge_chk = CheckMenuItem::new("启用本地 CRLF 桥接 (127.0.0.1:18880)", true, init_bridge, None);
        let autostart_chk = CheckMenuItem::new("开机静默自启 (托盘常驻)", true, is_autostart_enabled(), None);
        let admin_item = MenuItem::new("以管理员身份重启 (启用 WinDivert 内核)", !admin, None);
        let quit_item = MenuItem::new("退出 zapret-forge", true, None);

        let _ = menu.append(&status_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&open_item);
        let _ = menu.append(&toggle_daemon_item);
        let _ = menu.append(&reload_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&strat_sub);
        let _ = menu.append(&circ_chk);
        let _ = menu.append(&bridge_chk);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&autostart_chk);
        if !admin {
            let _ = menu.append(&admin_item);
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let icon = make_shield_icon("STANDBY").ok_or_else(|| "Failed to build tray icon".to_string())?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(format!("zapret-forge v{} — {ui_url}", env!("CARGO_PKG_VERSION")))
            .with_icon(icon)
            .build()
            .map_err(|e| format!("TrayIconBuilder failed: {e}"))?;

        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        let mut last_left_open = Instant::now() - Duration::from_secs(5);
        let mut last_visual_state = String::new();

        unsafe {
            let timer_id = SetTimer(std::ptr::null_mut(), 1, 250, None);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_TIMER {
                    while let Ok(tev) = tray_rx.try_recv() {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = tev
                        {
                            if last_left_open.elapsed() >= Duration::from_millis(800) {
                                last_left_open = Instant::now();
                                open_url(&ui_url);
                            }
                        }
                    }
                    while let Ok(ev) = menu_rx.try_recv() {
                        if ev.id == open_item.id() {
                            open_url(&ui_url);
                        } else if ev.id == toggle_daemon_item.id() {
                            if daemon.is_running() {
                                daemon.stop();
                                toggle_daemon_item.set_text("启动后台抗 DPI 守护");
                            } else {
                                daemon.start(&rt);
                                toggle_daemon_item.set_text("停止后台抗 DPI 守护");
                            }
                        } else if ev.id == reload_item.id() {
                            daemon.notify_reload();
                        } else if ev.id == circ_chk.id() {
                            if let Ok((mut cfg, _)) = load_config(&config_path) {
                                cfg.circular_enabled = circ_chk.is_checked();
                                if save_config(&cfg, &config_path, Some("tray-toggle-circular")).is_ok() {
                                    daemon.notify_reload();
                                }
                            }
                        } else if ev.id == bridge_chk.id() {
                            if let Ok((mut cfg, _)) = load_config(&config_path) {
                                cfg.crlf_bridge.enabled = bridge_chk.is_checked();
                                if save_config(&cfg, &config_path, Some("tray-toggle-bridge")).is_ok() {
                                    daemon.notify_reload();
                                }
                            }
                        } else if ev.id == autostart_chk.id() {
                            set_autostart(autostart_chk.is_checked());
                        } else if ev.id == admin_item.id() {
                            daemon.stop();
                            restart_as_admin();
                            PostQuitMessage(0);
                        } else if ev.id == quit_item.id() {
                            daemon.stop();
                            PostQuitMessage(0);
                        } else if let Some(sid) = strat_map.get(&ev.id) {
                            if let Ok((mut cfg, _)) = load_config(&config_path) {
                                cfg.active_strategy = sid.clone();
                                for s in &mut cfg.sets {
                                    if s.transport == "tcp" {
                                        s.strategy_id = sid.clone();
                                    }
                                }
                                if save_config(&cfg, &config_path, Some(&format!("tray-{sid}"))).is_ok() {
                                    daemon.notify_reload();
                                }
                            }
                        }
                    }

                    let snap = daemon.snapshot();
                    let sig = format!("{}|{}|{}", snap.state, snap.active_strategy, snap.running);
                    if sig != last_visual_state {
                        last_visual_state = sig;
                        status_item.set_text(format!("状态: {} · 策略: {}", snap.state, snap.active_strategy));
                        toggle_daemon_item.set_text(if snap.running {
                            "停止后台抗 DPI 守护"
                        } else {
                            "启动后台抗 DPI 守护"
                        });
                        let _ = tray.set_tooltip(Some(format!(
                            "zapret-forge [{}] 策略: {} ({})",
                            snap.state, snap.active_strategy, ui_url
                        )));
                        if let Some(ic) = make_shield_icon(&snap.state) {
                            let _ = tray.set_icon(Some(ic));
                        }
                    }
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if timer_id != 0 {
                KillTimer(std::ptr::null_mut(), timer_id);
            }
        }
        drop(tray);
        Ok(())
    }
}

#[cfg(windows)]
pub use win_tray::{acquire_single_instance, open_url, run_tray_loop};

#[cfg(not(windows))]
pub fn open_url(_url: &str) {}
