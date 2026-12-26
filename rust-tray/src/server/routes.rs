//! REST API & embedded static asset handlers for zapret-forge-tray Web Console.

use super::{apply_security_headers, json_err, AppState};
use crate::benchmark::{probe_dpi_phase, run_full_selfcheck, run_smart_benchmark};
use crate::boundary::run_boundary_probe;
use crate::cf_pool::refresh_cf_pool;
use crate::config::{
    atomic_write_json, has_unsafe_header_chars, resolve_path, rollback_snapshot, save_config,
    save_snapshot, validate_config, CanaryTarget, ProcessFilterConfig, TargetSet,
};
use crate::crlf_bridge::run_bridge_selftest;
use crate::nodes::{apply_extracted_nodes, extract_nodes_from_text};
use crate::privacy::{audit_workspace_privacy, redact_secrets_text, sanitize_json};
use crate::probes::{detect_physical_source_ip, probe_canary};
use crate::strategies::{
    build_packet_flow, compile_byedpi_args, compile_winws1_args, compile_winws2_args, get_strategy,
    list_strategies_json, Winws2CompileOpts,
};
use axum::extract::{Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;

#[derive(RustEmbed)]
#[folder = "../zapret_forge/ui/"]
struct UiAssets;

#[derive(Deserialize, Default)]
pub struct PrivacyQuery {
    privacy: Option<String>,
}

fn is_privacy(q: &PrivacyQuery) -> bool {
    matches!(q.privacy.as_deref().map(|s| s.to_ascii_lowercase()).as_deref(), Some("1" | "true" | "yes"))
}

pub async fn serve_index(State(st): State<Arc<AppState>>) -> Response {
    let Some(file) = UiAssets::get("index.html") else {
        return json_err(StatusCode::NOT_FOUND, "Embedded index.html missing");
    };
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let html = String::from_utf8_lossy(file.data.as_ref())
        .replace("__CSP_NONCE__", &nonce)
        .replace("__CSRF_TOKEN__", &st.csrf_token);
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    apply_security_headers(resp.headers_mut(), Some(&nonce));
    resp
}

pub async fn serve_css() -> Response {
    let Some(file) = UiAssets::get("style.css") else { return json_err(StatusCode::NOT_FOUND, "style.css missing"); };
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"));
    apply_security_headers(resp.headers_mut(), None);
    resp
}

pub async fn serve_js() -> Response {
    let Some(file) = UiAssets::get("app.js") else { return json_err(StatusCode::NOT_FOUND, "app.js missing"); };
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/javascript; charset=utf-8"));
    apply_security_headers(resp.headers_mut(), None);
    resp
}

pub async fn api_overview(State(st): State<Arc<AppState>>, Query(q): Query<PrivacyQuery>) -> Response {
    Json(st.build_overview(is_privacy(&q))).into_response()
}

pub async fn api_export_sanitized(State(st): State<Arc<AppState>>) -> Response {
    let payload = st.build_overview(true);
    let raw = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
    let mut resp = (StatusCode::OK, raw).into_response();
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"zapret-forge-diagnostics-sanitized.json\""),
    );
    apply_security_headers(resp.headers_mut(), None);
    resp
}

pub async fn api_privacy_audit(State(st): State<Arc<AppState>>) -> Response {
    let Ok((_, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    Json(audit_workspace_privacy(&root)).into_response()
}

pub async fn api_strategies() -> Response {
    Json(json!({"strategies": list_strategies_json()})).into_response()
}

pub async fn api_compile(State(st): State<Arc<AppState>>, Query(q): Query<PrivacyQuery>) -> Response {
    let Ok((cfg, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    let priv_mode = is_privacy(&q);
    let mut out = serde_json::Map::new();
    match compile_winws2_args(&cfg, &root, &Winws2CompileOpts { allow_empty_sets: true, ..Default::default() }) {
        Ok(v) => { out.insert("winws2".into(), json!(v)); }
        Err(e) => { out.insert("winws2_error".into(), json!(redact_secrets_text(&e, priv_mode))); }
    }
    match compile_winws1_args(&cfg, &root, None, true) {
        Ok(v) => { out.insert("winws1".into(), json!(v)); }
        Err(e) => { out.insert("winws1_error".into(), json!(redact_secrets_text(&e, priv_mode))); }
    }
    out.insert("byedpi".into(), json!(compile_byedpi_args(&cfg, None, None)));
    let val = Value::Object(out);
    Json(if priv_mode { sanitize_json(&val, Some(&root)) } else { val }).into_response()
}

pub async fn api_logs(State(st): State<Arc<AppState>>, Query(q): Query<PrivacyQuery>) -> Response {
    let Ok((cfg, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    let priv_mode = is_privacy(&q);
    let log_file = resolve_path(&root, &cfg.paths.log_dir).join("watchdog.log");
    let lines: Vec<String> = fs::read_to_string(&log_file)
        .map(|txt| {
            let all: Vec<&str> = txt.lines().collect();
            let start = all.len().saturating_sub(120);
            all[start..].iter().map(|l| redact_secrets_text(l, priv_mode)).collect()
        })
        .unwrap_or_default();
    Json(json!({"lines": lines, "privacy_mode": priv_mode})).into_response()
}

pub async fn api_jobs(State(st): State<Arc<AppState>>, Query(q): Query<PrivacyQuery>) -> Response {
    let snap: HashMap<String, Value> = st.jobs.lock().map(|m| m.clone()).unwrap_or_default();
    let v = json!({"jobs": snap});
    Json(if is_privacy(&q) { sanitize_json(&v, None) } else { v }).into_response()
}

pub async fn api_boundary_run(State(st): State<Arc<AppState>>) -> Response {
    let hub = st.clone();
    let job = st.start_job("boundary", move || async move {
        let rep = run_boundary_probe("1.1.1.1", 443, "cloudflare.com", None).await;
        if let Ok((cfg, root)) = hub.load() {
            let _ = atomic_write_json(&resolve_path(&root, &cfg.paths.state_dir).join("boundary-latest.json"), &rep);
        }
        rep
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

pub async fn api_benchmark_run(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let mode = body["mode"].as_str().unwrap_or("auto").to_string();
    let trials = body["trials"].as_u64().unwrap_or(2).clamp(1, 5) as usize;
    let custom: Option<Vec<CanaryTarget>> = body
        .get("targets")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let hub = st.clone();
    let job = st.start_job("benchmark", move || async move {
        let Ok((cfg, root)) = hub.load() else { return json!({"ok": false, "error": "config load failed"}); };
        let rep = run_smart_benchmark(&cfg, &root, custom, &mode, trials).await;
        let _ = atomic_write_json(&resolve_path(&root, &cfg.paths.state_dir).join("benchmark-latest.json"), &rep);
        rep
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

pub async fn api_strategy_apply(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let Ok((mut cfg, _)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    let sid = body["strategy_id"].as_str().unwrap_or("").trim();
    if !sid.is_empty() {
        let Some(spec) = get_strategy(sid) else {
            return json_err(StatusCode::BAD_REQUEST, &format!("Unknown strategy: {sid}"));
        };
        cfg.active_strategy = sid.to_string();
        for s in &mut cfg.sets {
            if s.transport == spec.transport {
                s.strategy_id = sid.to_string();
            }
        }
    }
    if let Some(arr) = body.get("circular_chain").and_then(|v| v.as_array()) {
        let valid: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|id| get_strategy(id).is_some())
            .map(String::from)
            .collect();
        if valid.len() >= 2 {
            cfg.circular.strategies = valid.clone();
            for s in &mut cfg.sets {
                if s.id == "primary-tls" {
                    s.circular_strategies = valid.clone();
                    s.strategy_mode = "circular".into();
                }
            }
        }
    }
    if let Some(ce) = body.get("circular_enabled").and_then(|v| v.as_bool()) {
        cfg.circular_enabled = ce;
    }
    let reason = format!("apply-{}", if sid.is_empty() { "circular" } else { sid });
    match save_config(&cfg, &st.config_path, Some(&reason)) {
        Ok(snap) => {
            st.daemon.notify_reload();
            Json(json!({"ok": true, "snapshot": snap, "config": cfg})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn api_sets_update(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let Ok((mut cfg, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    let Some(sets_val) = body.get("sets") else { return json_err(StatusCode::BAD_REQUEST, "sets required"); };
    let Ok(sets) = serde_json::from_value::<Vec<TargetSet>>(sets_val.clone()) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid sets format");
    };
    cfg.sets = sets;
    if let Some(pf_val) = body.get("process_filter") {
        if let Ok(pf) = serde_json::from_value::<ProcessFilterConfig>(pf_val.clone()) {
            cfg.process_filter = pf;
        }
    }
    let errs = validate_config(&cfg, Some(&root));
    if !errs.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, &errs.join("; "));
    }
    match save_config(&cfg, &st.config_path, Some("sets-update")) {
        Ok(snap) => {
            st.daemon.notify_reload();
            Json(json!({"ok": true, "snapshot": snap, "config": cfg})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn api_nodes_import(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let text = body["text"].as_str().unwrap_or("");
    if text.trim().is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Empty subscription / Clash YAML text");
    }
    let resolve_dns = body.get("resolve_dns").and_then(|v| v.as_bool()).unwrap_or(true);
    let apply = body.get("apply").and_then(|v| v.as_bool()).unwrap_or(true);
    let extracted = extract_nodes_from_text(text, resolve_dns).await;
    let mut written = json!({});
    if apply && extracted["total_nodes"].as_u64().unwrap_or(0) > 0 {
        if let Ok((mut cfg, root)) = st.load() {
            written = apply_extracted_nodes(&mut cfg, &root, &extracted);
            let _ = save_config(&cfg, &st.config_path, Some("nodes-import"));
            st.daemon.notify_reload();
        }
    }
    Json(json!({"ok": true, "extracted": extracted, "written": written})).into_response()
}

pub async fn api_cf_refresh(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let ws_host = body["ws_host"].as_str().unwrap_or("").trim().to_string();
    let ws_path = body["ws_path"].as_str().unwrap_or("/").trim().to_string();
    let port = body["port"].as_u64().unwrap_or(8880);
    if !(1..=65535).contains(&port) || has_unsafe_header_chars(&ws_host) || has_unsafe_header_chars(&ws_path) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid CF pool parameters");
    }
    let hub = st.clone();
    let job = st.start_job("cf_pool", move || async move {
        let Ok((cfg, root)) = hub.load() else { return json!({"ok": false, "error": "config load failed"}); };
        let ranges = resolve_path(&root, &cfg.cf_pool.ranges_file);
        let out = resolve_path(&root, &cfg.cf_pool.pool_file);
        refresh_cf_pool(&ranges, &out, port as u16, &ws_host, &ws_path, 5)
            .await
            .unwrap_or_else(|e| json!({"ok": false, "error": e}))
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

pub async fn api_probe_canary(Json(body): Json<Value>) -> Response {
    let Ok(c) = serde_json::from_value::<CanaryTarget>(body) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid canary payload");
    };
    let src_ip = detect_physical_source_ip();
    let res = probe_canary(&c, src_ip.as_deref()).await;
    Json(json!({"ok": true, "physical_source_ip": src_ip, "result": res})).into_response()
}

pub async fn api_snap_create(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let reason = body["reason"].as_str().unwrap_or("manual");
    let Ok((cfg, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    match save_snapshot(&cfg, &root, reason) {
        Ok(snap) => Json(json!({"ok": true, "snapshot": snap})).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn api_snap_rollback(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let sid = body["snapshot_id"].as_str().unwrap_or("").trim();
    if sid.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "snapshot_id required");
    }
    match rollback_snapshot(&st.config_path, sid) {
        Ok(restored) => {
            st.daemon.notify_reload();
            Json(json!({"ok": true, "config": restored})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn api_selfcheck_run(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let inc_b = body.get("include_boundary").and_then(|v| v.as_bool()).unwrap_or(true);
    let inc_br = body.get("include_bridge").and_then(|v| v.as_bool()).unwrap_or(true);
    let hub = st.clone();
    let job = st.start_job("selfcheck", move || async move {
        let Ok((cfg, root)) = hub.load() else { return json!({"overall_ok": false}); };
        let rep = run_full_selfcheck(&cfg, &root, &hub.config_path, inc_b, inc_br).await;
        let _ = atomic_write_json(&resolve_path(&root, &cfg.paths.state_dir).join("selfcheck-latest.json"), &rep);
        rep
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

pub async fn api_bridge_test(State(st): State<Arc<AppState>>) -> Response {
    let Ok((cfg, root)) = st.load() else { return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Config load error"); };
    let pool_path = resolve_path(&root, &cfg.cf_pool.pool_file);
    let res = run_bridge_selftest(&cfg.crlf_bridge.listen_host, cfg.crlf_bridge.listen_port, &pool_path).await;
    Json(res).into_response()
}

pub async fn api_phase_run(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let custom: Option<CanaryTarget> = body.get("target").and_then(|v| serde_json::from_value(v.clone()).ok());
    let hub = st.clone();
    let job = st.start_job("phase", move || async move {
        let Ok((cfg, root)) = hub.load() else { return json!({"ok": false}); };
        let ciadpi = resolve_path(&root, &cfg.paths.ciadpi_exe);
        let t = custom
            .or_else(|| cfg.canaries.iter().find(|c| !c.host.is_empty() && c.host != "203.0.113.10").cloned())
            .unwrap_or_else(|| CanaryTarget { host: "1.1.1.1".into(), port: 443, sni: "cloudflare.com".into(), ..Default::default() });
        probe_dpi_phase(&ciadpi, &t).await
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

pub async fn api_visualize(Json(body): Json<Value>) -> Response {
    let sid = body["strategy_id"].as_str().unwrap_or("campus_syndata_badseq");
    let Some(spec) = get_strategy(sid) else {
        return json_err(StatusCode::BAD_REQUEST, &format!("Unknown strategy: {sid}"));
    };
    Json(json!({"strategy": spec.to_json(), "packet_flow": build_packet_flow(&spec)})).into_response()
}

pub async fn api_daemon_control(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    match body["action"].as_str().unwrap_or("") {
        "start" => {
            let started = st.daemon.start(&st.rt_handle);
            Json(json!({"ok": true, "started": started, "running": st.daemon.is_running()})).into_response()
        }
        "stop" => {
            st.daemon.stop();
            Json(json!({"ok": true, "running": false})).into_response()
        }
        "reload" => {
            st.daemon.notify_reload();
            Json(json!({"ok": true, "reloaded": true})).into_response()
        }
        other => json_err(StatusCode::BAD_REQUEST, &format!("Unknown daemon action: {other}")),
    }
}
