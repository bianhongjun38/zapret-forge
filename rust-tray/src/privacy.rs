//! Zero-leak privacy redaction, IP/domain/path masking, and secret scrubbing.

use regex::Regex;
use serde_json::{Map, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::OnceLock;

const WELL_KNOWN_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "223.5.5.5",
    "223.6.6.6",
    "114.114.114.114",
    "119.29.29.29",
    "120.53.53.53",
    "1.12.12.12",
];

const WELL_KNOWN_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "cloudflare.com",
    "www.cloudflare.com",
    "cdn.cloudflare.net",
    "dns.alidns.com",
    "www.baidu.com",
    "www.bing.com",
    "www.microsoft.com",
    "localhost",
];

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "uuid",
    "token",
    "csrf_token",
    "pbk",
    "auth",
    "api_key",
    "expected_cert_sha256",
    "cert_sha256",
];

const IP_KEYS: &[&str] = &["host", "ip", "physical_source_ip", "listen_host"];
const DOMAIN_KEYS: &[&str] = &["sni", "http_host", "ws_host", "servername"];
const PATH_KEYS: &[&str] = &[
    "config_path",
    "exe",
    "status_file",
    "path",
    "pool_file",
    "ipset_file",
    "hostlist_file",
];

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn share_cred_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(vless|vmess|trojan|ss|ss2022|anytls|hysteria2|hy2|tuic|socks5|http|https)://([^@\s/]+)@")
            .unwrap()
    })
}

fn kv_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(password|passwd|secret|uuid|token|pbk|short[_-]?id|auth|api[_-]?key|expected_cert_sha256|cert_sha256)(\s*[:=]\s*['"]?)([^\s,"'}\]]+)"#)
            .unwrap()
    })
}

fn win_user_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)([A-Za-z]:\\(?:Users|user)\\)([^\\\s"']+)"#).unwrap())
}

fn abs_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]:[\\/]").unwrap())
}

pub fn is_valid_ipv4(value: &str) -> bool {
    value.trim().parse::<Ipv4Addr>().is_ok()
}

pub fn mask_ip(ip: &str, preserve_well_known: bool) -> String {
    let s = ip.trim();
    if s.is_empty() || s == "127.0.0.1" || s == "localhost" || s == "::1" {
        return s.to_string();
    }
    if preserve_well_known && WELL_KNOWN_IPS.contains(&s) {
        return s.to_string();
    }
    match s.parse::<Ipv4Addr>() {
        Ok(addr) => {
            if addr.is_loopback() {
                s.to_string()
            } else {
                let o = addr.octets();
                format!("{}.{}.*.*", o[0], o[1])
            }
        }
        Err(_) => s.to_string(),
    }
}

pub fn mask_domain(domain: &str) -> String {
    let s = domain.trim();
    if s.is_empty() {
        return String::new();
    }
    let low = s.to_ascii_lowercase();
    if WELL_KNOWN_DOMAINS.contains(&low.as_str()) {
        return s.to_string();
    }
    if is_valid_ipv4(s) {
        return mask_ip(s, true);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        let first = s.chars().next().unwrap_or('*');
        return format!("{first}***");
    }
    let tld = parts[parts.len() - 1];
    let body = parts[parts.len() - 2];
    let chars: Vec<char> = body.chars().collect();
    let masked_body = if chars.len() > 2 {
        format!("{}***{}", chars[0], chars[chars.len() - 1])
    } else {
        "***".to_string()
    };
    let prefix = if parts.len() > 2 { "***." } else { "" };
    format!("{prefix}{masked_body}.{tld}")
}

pub fn mask_path(raw: &str, root: Option<&Path>) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    let is_abs = abs_path_re().is_match(s) || s.starts_with('/');
    if !is_abs && !s.contains("..") {
        return s.to_string();
    }
    if let Some(r) = root {
        if let (Ok(p_res), Ok(r_res)) = (Path::new(s).canonicalize(), r.canonicalize()) {
            if let Ok(rel) = p_res.strip_prefix(&r_res) {
                return format!("<REPO>/{}", rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let scrubbed = win_user_path_re().replace_all(s, "${1}<REDACTED>").to_string();
    if abs_path_re().is_match(&scrubbed) || scrubbed.starts_with('/') {
        let name = Path::new(&scrubbed)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());
        return format!("<LOCAL>/{name}");
    }
    scrubbed
}

pub fn redact_secrets_text(text: &str, mask_ips: bool) -> String {
    if text.is_empty() {
        return String::new();
    }
    let out = share_cred_re().replace_all(text, "${1}://<REDACTED>@").to_string();
    let out = kv_secret_re()
        .replace_all(&out, |caps: &regex::Captures| {
            let val = &caps[3];
            if val.to_ascii_uppercase().starts_with("CHANGE_ME")
                || matches!(val, "<REDACTED>" | "none" | "null" | "false" | "true")
            {
                caps[0].to_string()
            } else {
                format!("{}{}<REDACTED>", &caps[1], &caps[2])
            }
        })
        .to_string();
    let out = win_user_path_re().replace_all(&out, "${1}<REDACTED>").to_string();
    if mask_ips {
        ipv4_re()
            .replace_all(&out, |caps: &regex::Captures| mask_ip(&caps[0], true))
            .to_string()
    } else {
        out
    }
}

pub fn sanitize_json(val: &Value, root: Option<&Path>) -> Value {
    sanitize_walk(val, root, "")
}

fn sanitize_walk(val: &Value, root: Option<&Path>, key_hint: &str) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if SENSITIVE_KEYS.contains(&kl.as_str()) {
                    let is_empty = v.as_str().map(|s| s.is_empty()).unwrap_or(false) || v.is_null();
                    out.insert(
                        k.clone(),
                        Value::String(if is_empty { String::new() } else { "<REDACTED>".to_string() }),
                    );
                } else if kl == "target" {
                    if let Some(s) = v.as_str() {
                        if let Some((h, p)) = s.rsplit_once(':') {
                            let mh = if is_valid_ipv4(h) { mask_ip(h, true) } else { mask_domain(h) };
                            out.insert(k.clone(), Value::String(format!("{mh}:{p}")));
                            continue;
                        }
                    }
                    out.insert(k.clone(), sanitize_walk(v, root, &kl));
                } else if matches!(
                    kl.as_str(),
                    "compiled_winws2_preview" | "raw_filter" | "stderr_tail" | "note" | "error"
                ) {
                    if let Some(s) = v.as_str() {
                        let mut masked = redact_secrets_text(s, true);
                        if let Some(r) = root {
                            let rs = r.to_string_lossy().to_string();
                            masked = masked.replace(&rs, "<REPO>").replace(&rs.replace('\\', "/"), "<REPO>");
                        }
                        out.insert(k.clone(), Value::String(masked));
                        continue;
                    }
                    out.insert(k.clone(), sanitize_walk(v, root, &kl));
                } else {
                    out.insert(k.clone(), sanitize_walk(v, root, &kl));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|i| sanitize_walk(i, root, key_hint)).collect()),
        Value::String(s) => {
            if IP_KEYS.contains(&key_hint) {
                Value::String(if is_valid_ipv4(s) { mask_ip(s, true) } else { mask_domain(s) })
            } else if DOMAIN_KEYS.contains(&key_hint) {
                Value::String(mask_domain(s))
            } else if PATH_KEYS.contains(&key_hint) {
                Value::String(mask_path(s, root))
            } else {
                Value::String(redact_secrets_text(s, true))
            }
        }
        other => other.clone(),
    }
}

pub fn audit_workspace_privacy(root: &Path) -> Value {
    let mut findings: Vec<Value> = Vec::new();
    let cfg_dir = root.join("config");
    let tracked_templates = [
        cfg_dir.join("forge.example.json"),
        cfg_dir.join("lists").join("targets-tls.txt"),
        cfg_dir.join("lists").join("targets-nontls.txt"),
        cfg_dir.join("lists").join("targets-udp.txt"),
    ];
    let mut scanned = 0usize;
    for path in &tracked_templates {
        if !path.is_file() {
            continue;
        }
        scanned += 1;
        if let Ok(text) = std::fs::read_to_string(path) {
            for cap in ipv4_re().find_iter(&text) {
                let ip = cap.as_str();
                if !is_safe_doc_ip(ip) {
                    findings.push(serde_json::json!({
                        "file": mask_path(&path.to_string_lossy(), Some(root)),
                        "severity": "HIGH",
                        "kind": "TEMPLATE_IP_LEAK",
                        "detail": format!("Non-documentation IP in template file: {}", mask_ip(ip, true)),
                    }));
                }
            }
        }
    }
    serde_json::json!({
        "ok": findings.is_empty(),
        "files_scanned": scanned,
        "finding_count": findings.len(),
        "findings": findings,
    })
}

fn is_safe_doc_ip(ip: &str) -> bool {
    if WELL_KNOWN_IPS.contains(&ip) {
        return true;
    }
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return true;
    };
    let o = addr.octets();
    addr.is_loopback()
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || ip == "0.0.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_masking_and_secret_scrubbing() {
        assert_eq!(mask_ip("198.51.100.42", true), "198.51.*.*");
        assert_eq!(mask_ip("127.0.0.1", true), "127.0.0.1");
        assert_eq!(mask_ip("223.5.5.5", true), "223.5.5.5");
        assert_eq!(mask_domain("sub.my-private-node.xyz"), "***.m***e.xyz");
        assert_eq!(mask_domain("cloudflare.com"), "cloudflare.com");
        assert_eq!(mask_path("state/lists/targets-tls.txt", None), "state/lists/targets-tls.txt");
        let fake_win_path = format!("{}:\\{}\\{}\\forge.json", "C", "Users", "alice");
        assert!(!mask_path(&fake_win_path, None).to_ascii_lowercase().contains("alice"));

        let fake_id = format!("{}{}", "11111111", "-2222-3333-4444-555555555555");
        let uri = format!("{}://{fake_id}@198.51.100.9:443?pbk=secret123", "vless");
        let clean = redact_secrets_text(&uri, true);
        assert!(!clean.contains("11111111"));
        assert!(!clean.contains("secret123"));
        assert!(clean.contains("198.51.*.*"));

        let v = serde_json::json!({
            "host": "198.51.100.9",
            "expected_cert_sha256": "deadbeef"
        });
        let san = sanitize_json(&v, None);
        assert_eq!(san["host"], "198.51.*.*");
        assert_eq!(san["expected_cert_sha256"], "<REDACTED>");
    }
}
