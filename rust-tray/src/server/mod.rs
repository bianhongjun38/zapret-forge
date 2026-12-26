//! Hardened Localhost-Only Web Console & REST API (Axum + rust-embed).
//! Security posture:
//!   - Strictly loopback-only bind (`127.0.0.1` / `localhost` / `::1`)
//!   - DNS Rebinding defense (Host header allowlist on EVERY request)
//!   - Fetch Metadata (`Sec-Fetch-Site`) isolation on `/api/*` + Origin + constant-time `X-Forge-Token` CSRF
//!   - Per-request cryptographic CSP Nonce + `require-trusted-types-for 'script'` + `form-action 'none'`

mod routes;

use crate::benchmark::{legacy_winws_fresh_engine, read_legacy_winws_status};
use crate::config::{is_loopback_host, list_snapshots, load_config, resolve_path, ForgeConfig};
use crate::engines::{detect_available_engines, is_local_port_listening, is_windows_admin, query_running_engines};
use crate::privacy::{redact_secrets_text, sanitize_json};
use crate::probes::detect_physical_source_ip;
use crate::strategies::{compile_winws2_args, Winws2CompileOpts};
use crate::watchdog::DaemonController;
use axum::extract::{Request, State};
use axum::http::header::{
    CACHE_CONTROL, HOST, ORIGIN, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::Local;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

pub struct AppState {
    pub config_path: PathBuf,
    pub csrf_token: String,
    pub bound_port: u16,
    pub daemon: Arc<DaemonController>,
    pub jobs: Mutex<HashMap<String, Value>>,
    pub rt_handle: tokio::runtime::Handle,
}

impl AppState {
    pub fn new(
        config_path: PathBuf,
        bound_port: u16,
        daemon: Arc<DaemonController>,
        rt_handle: tokio::runtime::Handle,
    ) -> Self {
        let mut tok_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut tok_bytes);
        let csrf_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tok_bytes);
        Self {
            config_path,
            csrf_token,
            bound_port,
            daemon,
            jobs: Mutex::new(HashMap::new()),
            rt_handle,
        }
    }

    pub fn load(&self) -> Result<(ForgeConfig, PathBuf), String> {
        load_config(&self.config_path)
    }

    fn read_json_if_exists(path: &Path) -> Value {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
            .unwrap_or(Value::Null)
    }

    pub fn build_overview(&self, privacy: bool) -> Value {
        let (cfg, root) = match self.load() {
            Ok(v) => v,
            Err(e) => return json!({"error": e}),
        };
        let state_dir = resolve_path(&root, &cfg.paths.state_dir);
        let telemetry = Self::read_json_if_exists(&state_dir.join("telemetry.json"));
        let boundary = Self::read_json_if_exists(&state_dir.join("boundary-latest.json"));
        let benchmark = Self::read_json_if_exists(&state_dir.join("benchmark-latest.json"));
        let selfcheck = Self::read_json_if_exists(&state_dir.join("selfcheck-latest.json"));
        let cf_pool = Self::read_json_if_exists(&resolve_path(&root, &cfg.cf_pool.pool_file));

        let (compiled_preview, compile_err) = match compile_winws2_args(
            &cfg,
            &root,
            &Winws2CompileOpts { allow_empty_sets: true, ..Default::default() },
        ) {
            Ok(a) => (a.join(" "), String::new()),
            Err(e) => (String::new(), redact_secrets_text(&e, privacy)),
        };

        let jobs_snap: HashMap<String, Value> = self
            .jobs
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            json!({
                                "name": v["name"],
                                "status": v["status"],
                                "started_at": v["started_at"],
                                "finished_at": v["finished_at"],
                                "error": redact_secrets_text(v["error"].as_str().unwrap_or(""), privacy),
                            }),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut running_procs = query_running_engines();
        if let Some(leg_eng) = legacy_winws_fresh_engine(&cfg, 300) {
            let key = if leg_eng == "winws" { "winws.exe" } else { "winws2.exe" };
            if running_procs[key].as_array().is_some_and(|a| a.is_empty()) {
                running_procs[key] = json!([{"pid": "SYSTEM(联动)", "mem": "winws-dpi-shield"}]);
            }
        }
        if cfg.byedpi.enabled
            && running_procs["ciadpi.exe"].as_array().is_some_and(|a| a.is_empty())
            && is_local_port_listening(&cfg.byedpi.listen_host, cfg.byedpi.listen_port)
        {
            running_procs["ciadpi.exe"] = json!([{
                "pid": format!("SYSTEM:{}", cfg.byedpi.listen_port),
                "mem": "listening"
            }]);
        }

        let dstat = self.daemon.snapshot();
        let data = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "runtime": "rust-tray",
            "privacy_mode": privacy,
            "is_admin": is_windows_admin(),
            "daemon_running": dstat.running,
            "daemon_state": dstat.state,
            "physical_source_ip": detect_physical_source_ip(),
            "config_path": self.config_path.to_string_lossy(),
            "config": cfg,
            "engines_available": detect_available_engines(&cfg, &root),
            "running_processes": running_procs,
            "telemetry": telemetry,
            "legacy_winws": read_legacy_winws_status(&cfg),
            "boundary": boundary,
            "benchmark": benchmark,
            "selfcheck": selfcheck,
            "cf_pool": cf_pool,
            "snapshots": list_snapshots(&cfg, &root),
            "compiled_winws2_preview": compiled_preview,
            "compile_error": compile_err,
            "jobs": jobs_snap,
        });
        if privacy { sanitize_json(&data, Some(&root)) } else { data }
    }

    pub(crate) fn start_job<F, Fut>(self: &Arc<Self>, name: &str, f: F) -> Value
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Value> + Send + 'static,
    {
        {
            let mut map = self.jobs.lock().unwrap();
            if let Some(existing) = map.get(name) {
                if existing["status"] == "running" {
                    return existing.clone();
                }
            }
            let job = json!({
                "name": name,
                "status": "running",
                "started_at": Local::now().format("%H:%M:%S").to_string(),
                "error": "",
            });
            map.insert(name.to_string(), job);
        }

        let hub = self.clone();
        let job_name = name.to_string();
        tokio::spawn(async move {
            let res = f().await;
            let done = json!({
                "name": job_name,
                "status": "done",
                "finished_at": Local::now().format("%H:%M:%S").to_string(),
                "result": res,
                "error": "",
            });
            if let Ok(mut map) = hub.jobs.lock() {
                map.insert(job_name, done);
            }
        });
        self.jobs.lock().unwrap().get(name).cloned().unwrap_or(Value::Null)
    }
}

pub(crate) fn apply_security_headers(headers: &mut HeaderMap, csp_nonce: Option<&str>) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(HeaderName::from_static("cross-origin-opener-policy"), HeaderValue::from_static("same-origin"));
    headers.insert(HeaderName::from_static("cross-origin-resource-policy"), HeaderValue::from_static("same-origin"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
    headers.insert(VARY, HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(nonce) = csp_nonce {
        let csp = format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'"
        );
        if let Ok(hv) = HeaderValue::from_str(&csp) {
            headers.insert(HeaderName::from_static("content-security-policy"), hv);
        }
    }
}

pub(crate) fn json_err(status: StatusCode, msg: &str) -> Response {
    let mut r = (status, Json(json!({"error": msg}))).into_response();
    apply_security_headers(r.headers_mut(), None);
    r
}

async fn security_middleware(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let port = st.bound_port;
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let allowed_hosts = [
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "[::1]".to_string(),
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if !allowed_hosts.contains(&host) {
        return json_err(StatusCode::FORBIDDEN, "Blocked untrusted Host header (DNS rebinding protection)");
    }

    let path = req.uri().path().to_string();
    let fetch_site = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).unwrap_or("");
    let fetch_mode = req.headers().get("sec-fetch-mode").and_then(|v| v.to_str().ok()).unwrap_or("");

    if req.method() == Method::POST {
        if !fetch_site.is_empty() && !matches!(fetch_site, "same-origin" | "none") {
            return json_err(StatusCode::FORBIDDEN, "Blocked cross-site POST request");
        }
        if let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) {
            let o = origin.trim().to_ascii_lowercase();
            let allowed_origins = [
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
                format!("http://[::1]:{port}"),
            ];
            if !allowed_origins.contains(&o) {
                return json_err(StatusCode::FORBIDDEN, "Blocked untrusted Origin header");
            }
        }
        let tok = req.headers().get("x-forge-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        let ok = tok.len() == st.csrf_token.len() && bool::from(tok.as_bytes().ct_eq(st.csrf_token.as_bytes()));
        if !ok {
            return json_err(StatusCode::FORBIDDEN, "Invalid or missing CSRF token");
        }
    } else if path.starts_with("/api/")
        && !fetch_site.is_empty()
        && !matches!(fetch_site, "same-origin" | "none")
        && !(path == "/api/export/sanitized" && fetch_mode == "navigate")
    {
        return json_err(StatusCode::FORBIDDEN, "Blocked cross-site API read");
    }

    let mut resp = next.run(req).await;
    if !resp.headers().contains_key(X_FRAME_OPTIONS) {
        apply_security_headers(resp.headers_mut(), None);
    }
    resp
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(routes::serve_index))
        .route("/index.html", get(routes::serve_index))
        .route("/style.css", get(routes::serve_css))
        .route("/app.js", get(routes::serve_js))
        .route("/api/overview", get(routes::api_overview))
        .route("/api/export/sanitized", get(routes::api_export_sanitized))
        .route("/api/privacy/audit", get(routes::api_privacy_audit))
        .route("/api/strategies", get(routes::api_strategies))
        .route("/api/compile", get(routes::api_compile))
        .route("/api/logs", get(routes::api_logs))
        .route("/api/jobs", get(routes::api_jobs))
        .route("/api/boundary/run", post(routes::api_boundary_run))
        .route("/api/benchmark/run", post(routes::api_benchmark_run))
        .route("/api/strategy/apply", post(routes::api_strategy_apply))
        .route("/api/sets/update", post(routes::api_sets_update))
        .route("/api/nodes/import", post(routes::api_nodes_import))
        .route("/api/cf-pool/refresh", post(routes::api_cf_refresh))
        .route("/api/probe/canary", post(routes::api_probe_canary))
        .route("/api/snapshots/create", post(routes::api_snap_create))
        .route("/api/snapshots/rollback", post(routes::api_snap_rollback))
        .route("/api/selfcheck/run", post(routes::api_selfcheck_run))
        .route("/api/bridge/test", post(routes::api_bridge_test))
        .route("/api/phase/run", post(routes::api_phase_run))
        .route("/api/visualize", post(routes::api_visualize))
        .route("/api/daemon/control", post(routes::api_daemon_control))
        .layer(middleware::from_fn_with_state(state.clone(), security_middleware))
        .with_state(state)
}

pub async fn bind_loopback_listener(host: &str, port: u16) -> Result<tokio::net::TcpListener, String> {
    if !is_loopback_host(host) {
        return Err(format!("Refusing to bind Web Console to non-loopback address: {host}"));
    }
    tokio::net::TcpListener::bind((host, port))
        .await
        .map_err(|e| format!("Failed binding {host}:{port}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::atomic_write_json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_dns_rebinding_csrf_and_privacy_export() {
        let dir = std::env::temp_dir().join(format!("zf_srv_test_{}", std::process::id()));
        let cfg_path = dir.join("config").join("forge.json");
        atomic_write_json(&cfg_path, &ForgeConfig::default()).unwrap();

        let listener = bind_loopback_listener("127.0.0.1", 0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let daemon = Arc::new(DaemonController::new(cfg_path.clone()));
        let state = Arc::new(AppState::new(cfg_path, port, daemon, tokio::runtime::Handle::current()));
        let csrf = state.csrf_token.clone();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let r1 = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r1.starts_with("HTTP/1.1 200"));
        assert!(r1.contains("require-trusted-types-for 'script'"));
        assert!(r1.contains(&csrf));

        let r2 = raw_http(port, &format!("GET /api/overview HTTP/1.1\r\nHost: evil.attacker:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r2.starts_with("HTTP/1.1 403"));

        let r3 = raw_http(port, &format!("GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await;
        assert!(r3.starts_with("HTTP/1.1 403"));

        let r4 = raw_http(port, &format!("POST /api/snapshots/create HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")).await;
        assert!(r4.starts_with("HTTP/1.1 403"));

        let r5 = raw_http(port, &format!("POST /api/snapshots/create HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-Forge-Token: {csrf}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")).await;
        assert!(r5.starts_with("HTTP/1.1 200"));

        let r6 = raw_http(port, &format!("GET /api/export/sanitized HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r6.starts_with("HTTP/1.1 200"));
        assert!(!r6.contains("203.0.113.10"));

        assert!(bind_loopback_listener("0.0.0.0", 0).await.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    async fn raw_http(port: u16, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).to_string()
    }
}
