//! Native Windows 11 Desktop Application Shell (tao + wry WebView2 + Win11 DWM rounded corners +
//! Dark/Light theme sync + Custom frameless drag titlebar + System Tray integration).
//! Zero browser tabs are ever opened by default; closing the window hides cleanly to the system tray.

#[cfg(windows)]
mod win_desktop {
    use crate::config::{load_config, save_config};
    use crate::engines::is_windows_admin;
    use crate::strategies::strategy_vault;
    use crate::watchdog::DaemonController;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
    use tao::window::{Icon as WindowIcon, Window, WindowBuilder};
    use tokio::sync::watch;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{Icon as TrayIconImg, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND};
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWCP_ROUND, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DWMWA_WINDOW_CORNER_PREFERENCE,
    };
    use windows_sys::Win32::System::Threading::{CreateMutexW, CREATE_NO_WINDOW};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL,
    };
    use wry::{WebContext, WebViewBuilder};

    const WINDOW_TITLE: &str = "zapret-forge";
    const AUTOSTART_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const AUTOSTART_REG_NAME: &str = "ZapretForgeDesktop";

    enum UserEvent {
        Menu(MenuEvent),
        Tray(TrayIconEvent),
        Ipc(String),
        Tick,
    }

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

    pub fn focus_existing_window() -> bool {
        let title = wide(WINDOW_TITLE);
        unsafe {
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if hwnd.is_null() {
                return false;
            }
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
            true
        }
    }

    pub fn restart_as_admin() {
        let Ok(exe) = std::env::current_exe() else { return };
        let op = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let params = wide("");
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
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let name = wide("Local\\ZapretForgeDesktopSingleInstance");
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
                    .args([
                        "add",
                        AUTOSTART_REG_KEY,
                        "/v",
                        AUTOSTART_REG_NAME,
                        "/t",
                        "REG_SZ",
                        "/d",
                        &val,
                        "/f",
                    ])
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

    fn apply_win11_dwm(window: &Window, dark: bool) {
        let hwnd = window.hwnd() as HWND;
        unsafe {
            let corner_pref = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                (&corner_pref as *const i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
            let dark_val: i32 = if dark { 1 } else { 0 };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&dark_val as *const i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }

    fn show_and_focus(window: &Window) {
        window.set_visible(true);
        window.set_minimized(false);
        window.set_focus();
    }

    /// Generate crisp 32x32 RGBA shield emblem programmatically (shared by Taskbar & System Tray).
    fn build_shield_rgba(tone: &str) -> Vec<u8> {
        let (r0, g0, b0) = match tone {
            "HEALTHY" => (0u8, 181u8, 120u8),
            "COEXIST" => (0u8, 168u8, 150u8),
            "DEGRADED" | "SYN_COOLDOWN" => (245u8, 158u8, 11u8),
            "ERROR" => (240u8, 68u8, 56u8),
            _ => (0u8, 136u8, 255u8),
        };
        let mut rgba = vec![0u8; 32 * 32 * 4];
        for y in 0..32i32 {
            for x in 0..32i32 {
                let idx = ((y * 32 + x) * 4) as usize;
                let dx = (x - 16).abs() as f32;
                let top_ok = (3..=28).contains(&y);
                let max_half = if y < 16 {
                    11.8
                } else {
                    (11.8 * (1.0 - (y - 16) as f32 / 13.5)).max(0.0)
                };
                if top_ok && dx <= max_half {
                    let border = dx >= max_half - 1.5 || y <= 4 || y >= 27;
                    let check_left = (11..=16).contains(&x) && (y - (x + 4)).abs() <= 1;
                    let check_right = (15..=22).contains(&x) && (y - (34 - x)).abs() <= 1;
                    let (r, g, b) = if check_left || check_right {
                        (255, 255, 255)
                    } else if border {
                        (
                            r0.saturating_add(38),
                            g0.saturating_add(38),
                            b0.saturating_add(38),
                        )
                    } else {
                        let grad = (y as f32 / 32.0) * 24.0;
                        (
                            r0.saturating_sub(grad as u8),
                            g0.saturating_sub((grad * 0.7) as u8),
                            b0,
                        )
                    };
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
                    rgba[idx + 3] = 255;
                }
            }
        }
        rgba
    }

    fn make_tray_icon(tone: &str) -> Option<TrayIconImg> {
        TrayIconImg::from_rgba(build_shield_rgba(tone), 32, 32).ok()
    }

    fn make_window_icon(tone: &str) -> Option<WindowIcon> {
        WindowIcon::from_rgba(build_shield_rgba(tone), 32, 32).ok()
    }

    pub fn run_desktop_app(
        ui_url: String,
        config_path: PathBuf,
        webview_data_dir: PathBuf,
        start_silent: bool,
        daemon: Arc<DaemonController>,
        rt: tokio::runtime::Handle,
        srv_stop_tx: watch::Sender<bool>,
    ) -> Result<(), String> {
        let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        let proxy = event_loop.create_proxy();

        let init_state = daemon.snapshot().state;
        let mut wb = WindowBuilder::new()
            .with_title(WINDOW_TITLE)
            .with_inner_size(LogicalSize::new(1240.0, 780.0))
            .with_min_inner_size(LogicalSize::new(900.0, 620.0))
            .with_decorations(false)
            .with_resizable(true)
            .with_visible(!start_silent)
            .with_undecorated_shadow(true);
        if let Some(win_ic) = make_window_icon(&init_state) {
            wb = wb.with_window_icon(Some(win_ic));
        }
        let window = wb
            .build(&event_loop)
            .map_err(|e| format!("Failed to create desktop window: {e}"))?;
        apply_win11_dwm(&window, false);

        let _ = std::fs::create_dir_all(&webview_data_dir);
        let mut web_ctx = WebContext::new(Some(webview_data_dir));
        let ipc_proxy = proxy.clone();
        let webview = WebViewBuilder::new_with_web_context(&mut web_ctx)
            .with_url(&ui_url)
            .with_background_color((242, 244, 248, 255))
            .with_devtools(cfg!(debug_assertions))
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(UserEvent::Ipc(req.body().to_string()));
            })
            .build(&window)
            .map_err(|e| format!("Failed to initialize WebView2: {e}"))?;

        let menu = Menu::new();
        let admin = is_windows_admin();
        let status_item = MenuItem::new(
            format!(
                "zapret-forge v{} ({})",
                env!("CARGO_PKG_VERSION"),
                if admin { "管理员" } else { "普通权限" }
            ),
            false,
            None,
        );
        let show_item = MenuItem::new("显示主窗口", true, None);
        let open_browser_item = MenuItem::new("在浏览器中打开备用控制台", true, None);
        let toggle_daemon_item = MenuItem::new(
            if daemon.is_running() {
                "停止后台抗 DPI 守护"
            } else {
                "启动后台抗 DPI 守护"
            },
            true,
            None,
        );
        let reload_item = MenuItem::new("热重载引擎配置", true, None);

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
        let _ = menu.append(&show_item);
        let _ = menu.append(&toggle_daemon_item);
        let _ = menu.append(&reload_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&strat_sub);
        let _ = menu.append(&circ_chk);
        let _ = menu.append(&bridge_chk);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&autostart_chk);
        let _ = menu.append(&open_browser_item);
        if !admin {
            let _ = menu.append(&admin_item);
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let init_icon =
            make_tray_icon(&init_state).ok_or_else(|| "Failed to build tray icon".to_string())?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(format!("zapret-forge v{} — 桌面客户端", env!("CARGO_PKG_VERSION")))
            .with_icon(init_icon)
            .build()
            .map_err(|e| format!("TrayIconBuilder failed: {e}"))?;

        let menu_proxy = proxy.clone();
        MenuEvent::set_event_handler(Some(move |ev| {
            let _ = menu_proxy.send_event(UserEvent::Menu(ev));
        }));
        let tray_proxy = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |ev| {
            let _ = tray_proxy.send_event(UserEvent::Tray(ev));
        }));

        let tick_proxy = proxy.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(900));
                if tick_proxy.send_event(UserEvent::Tick).is_err() {
                    break;
                }
            }
        });

        let mut last_visual_state = String::new();
        let mut last_tray_toggle = Instant::now() - Duration::from_secs(5);

        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            match event {
                Event::WindowEvent {
                    event: WindowEvent::CloseRequested,
                    ..
                } => {
                    window.set_visible(false);
                }
                Event::UserEvent(UserEvent::Tray(tev)) => {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = tev
                    {
                        if last_tray_toggle.elapsed() >= Duration::from_millis(350) {
                            last_tray_toggle = Instant::now();
                            if window.is_visible() && !window.is_minimized() {
                                window.set_visible(false);
                            } else {
                                show_and_focus(&window);
                            }
                        }
                    }
                }
                Event::UserEvent(UserEvent::Ipc(cmd)) => match cmd.as_str() {
                    "win:drag" => {
                        let _ = window.drag_window();
                    }
                    "win:minimize" => {
                        window.set_minimized(true);
                    }
                    "win:maximize" => {
                        window.set_maximized(!window.is_maximized());
                    }
                    "win:hide" => {
                        window.set_visible(false);
                    }
                    "theme:dark" => {
                        apply_win11_dwm(&window, true);
                    }
                    "theme:light" => {
                        apply_win11_dwm(&window, false);
                    }
                    "app:relaunch-admin" => {
                        daemon.stop();
                        let _ = srv_stop_tx.send(true);
                        restart_as_admin();
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                },
                Event::UserEvent(UserEvent::Menu(ev)) => {
                    if ev.id == show_item.id() {
                        show_and_focus(&window);
                    } else if ev.id == open_browser_item.id() {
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
                        let _ = srv_stop_tx.send(true);
                        restart_as_admin();
                        *control_flow = ControlFlow::Exit;
                    } else if ev.id == quit_item.id() {
                        daemon.stop();
                        let _ = srv_stop_tx.send(true);
                        *control_flow = ControlFlow::Exit;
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
                Event::UserEvent(UserEvent::Tick) => {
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
                            "zapret-forge [{}] 策略: {}",
                            snap.state, snap.active_strategy
                        )));
                        if let Some(ic) = make_tray_icon(&snap.state) {
                            let _ = tray.set_icon(Some(ic));
                        }
                    }
                }
                Event::LoopDestroyed => {
                    daemon.stop();
                    let _ = srv_stop_tx.send(true);
                    let _ = (&webview, &tray);
                }
                _ => {}
            }
        });
    }
}

#[cfg(windows)]
pub use win_desktop::{acquire_single_instance, focus_existing_window, open_url, run_desktop_app};

#[cfg(not(windows))]
pub fn open_url(_url: &str) {}
