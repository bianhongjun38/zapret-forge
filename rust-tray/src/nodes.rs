//! Universal Clash/Mihomo YAML + Share-Link + Base64 Proxy Node Extractor & Direct AliDNS DoH.
//! Strictly strips credentials and writes live IPSets ONLY to gitignored `state/lists/`.

use crate::config::ForgeConfig;
use crate::probes::{connect_bound, detect_physical_source_ip};
use base64::Engine;
use regex::Regex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const UDP_TYPES: &[&str] = &["hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"];
const TLS_DEFAULT_TYPES: &[&str] = &["trojan", "anytls"];
const NON_TLS_TYPES: &[&str] = &["ss", "shadowsocks", "ss2022", "ssr", "socks5", "http"];

fn hostname_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,253}$").unwrap())
}

pub fn is_ipv4(v: &str) -> bool {
    v.trim().parse::<Ipv4Addr>().is_ok()
}

pub async fn resolve_ipv4_doh(domain: &str, src_ip: Option<&str>) -> Vec<String> {
    let clean = domain.trim();
    if is_ipv4(clean) {
        return vec![clean.to_string()];
    }
    if clean.is_empty() || !hostname_re().is_match(clean) {
        return Vec::new();
    }
    let timeout = Duration::from_secs(4);
    let Ok(stream) = connect_bound("223.5.5.5", 443, timeout, src_ip).await else {
        return Vec::new();
    };
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let Ok(sn) = ServerName::try_from("dns.alidns.com".to_string()) else {
        return Vec::new();
    };
    let Ok(Ok(mut tls)) = tokio::time::timeout(timeout, connector.connect(sn, stream)).await else {
        return Vec::new();
    };
    let req = format!(
        "GET /resolve?name={clean}&type=1 HTTP/1.1\r\nHost: dns.alidns.com\r\nAccept: application/dns-json\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).await.is_err() {
        return Vec::new();
    }
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(timeout, tls.read_to_end(&mut raw)).await;
    let txt = String::from_utf8_lossy(&raw);
    let body = txt.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let body_trimmed = if let Some(idx) = body.find('{') { &body[idx..] } else { body };
    let body_clean = if let Some(end) = body_trimmed.rfind('}') {
        &body_trimmed[..=end]
    } else {
        body_trimmed
    };
    let Ok(val) = serde_json::from_str::<Value>(body_clean) else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    if let Some(arr) = val.get("Answer").and_then(|v| v.as_array()) {
        for ans in arr {
            if ans.get("type").and_then(|v| v.as_u64()) == Some(1) {
                if let Some(ip) = ans.get("data").and_then(|v| v.as_str()) {
                    let s = ip.trim().to_string();
                    if is_ipv4(&s) && !ips.contains(&s) {
                        ips.push(s);
                    }
                }
            }
        }
    }
    ips
}

#[derive(Debug, Clone)]
struct ParsedNode {
    name: String,
    ptype: String,
    host: String,
    port: u16,
    transport: String,
    bucket: String,
    probe_mode: String,
    sni: String,
    network: String,
}

fn classify_map(raw: &HashMap<String, String>) -> Option<ParsedNode> {
    let ptype = raw.get("type")?.trim().to_ascii_lowercase();
    let host = raw.get("server")?.trim().to_string();
    let port: u16 = raw.get("port")?.trim().parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    let name = raw
        .get("name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{ptype}-{host}:{port}"));
    let network = raw
        .get("network")
        .or_else(|| raw.get("transport"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".into());
    let tls_flag = raw
        .get("tls")
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "tls" | "reality"))
        .unwrap_or(false);
    let has_reality = raw.contains_key("reality-opts")
        || raw.get("pbk").map(|s| !s.is_empty()).unwrap_or(false)
        || raw.get("security").map(|s| s.eq_ignore_ascii_case("reality")).unwrap_or(false);
    let sni = raw
        .get("sni")
        .or_else(|| raw.get("servername"))
        .or_else(|| raw.get("host"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let (transport, bucket, probe_mode) = if UDP_TYPES.contains(&ptype.as_str()) {
        ("udp", "udp", "udp")
    } else if ptype == "mieru" {
        if network == "udp" { ("udp", "udp", "udp") } else { ("tcp", "unknown", "tcp") }
    } else if TLS_DEFAULT_TYPES.contains(&ptype.as_str()) || tls_flag || has_reality {
        ("tcp", "tls", "tls")
    } else if matches!(network.as_str(), "ws" | "http" | "h2" | "httpupgrade") && !tls_flag {
        ("tcp", "http", "http")
    } else if NON_TLS_TYPES.contains(&ptype.as_str()) || matches!(ptype.as_str(), "vmess" | "vless") {
        ("tcp", "unknown", "tcp")
    } else if matches!(port, 443 | 8443 | 2053 | 2083 | 2087 | 2096) {
        ("tcp", "tls", "tls")
    } else {
        ("tcp", "unknown", "tcp")
    };

    Some(ParsedNode {
        name,
        ptype,
        host,
        port,
        transport: transport.into(),
        bucket: bucket.into(),
        probe_mode: probe_mode.into(),
        sni,
        network,
    })
}

fn parse_flow_map(text: &str) -> HashMap<String, String> {
    let inner = text.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = Vec::new();
    let mut buf = String::new();
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    for ch in inner.chars() {
        if let Some(q) = in_quote {
            buf.push(ch);
            if ch == q { in_quote = None; }
            continue;
        }
        match ch {
            '\'' | '"' => { in_quote = Some(ch); buf.push(ch); }
            '{' | '[' => { depth += 1; buf.push(ch); }
            '}' | ']' => { depth = (depth - 1).max(0); buf.push(ch); }
            ',' if depth == 0 => { parts.push(buf.trim().to_string()); buf.clear(); }
            _ => buf.push(ch),
        }
    }
    if !buf.trim().is_empty() {
        parts.push(buf.trim().to_string());
    }
    let mut map = HashMap::new();
    for item in parts {
        if let Some((k, v)) = item.split_once(':') {
            let kk = k.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
            // Never retain credentials in parsed map
            if matches!(kk.as_str(), "password" | "uuid" | "pbk" | "auth" | "secret" | "token") {
                if kk == "pbk" && !v.trim().is_empty() {
                    map.insert("security".into(), "reality".into());
                }
                continue;
            }
            let vv = v.trim().trim_matches(|c| c == '\'' || c == '"').to_string();
            map.insert(kk, vv);
        }
    }
    map
}

fn parse_clash_yaml(text: &str) -> Vec<ParsedNode> {
    let mut raw_nodes: Vec<HashMap<String, String>> = Vec::new();
    let mut in_proxies = false;
    let mut cur: Option<HashMap<String, String>> = None;

    for raw_line in text.lines() {
        let stripped = raw_line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if stripped.starts_with("proxies:") {
            in_proxies = true;
            continue;
        }
        if in_proxies && !raw_line.starts_with([' ', '\t', '-']) && stripped.contains(':') {
            if let Some(m) = cur.take() { raw_nodes.push(m); }
            in_proxies = false;
            continue;
        }
        if !in_proxies {
            continue;
        }
        if stripped.starts_with("- {") && stripped.ends_with('}') {
            if let Some(m) = cur.take() { raw_nodes.push(m); }
            raw_nodes.push(parse_flow_map(stripped[1..].trim()));
        } else if let Some(rest) = stripped.strip_prefix("- ") {
            if let Some(m) = cur.take() { raw_nodes.push(m); }
            let mut m = HashMap::new();
            if let Some((k, v)) = rest.split_once(':') {
                let kk = k.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
                if !matches!(kk.as_str(), "password" | "uuid" | "auth" | "secret") {
                    m.insert(kk, v.trim().trim_matches(|c| c == '\'' || c == '"').to_string());
                }
            }
            cur = Some(m);
        } else if let Some(ref mut m) = cur {
            if let Some((k, v)) = stripped.split_once(':') {
                let kk = k.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
                if matches!(kk.as_str(), "password" | "uuid" | "auth" | "secret") {
                    continue;
                }
                let vv = v.trim().trim_matches(|c| c == '\'' || c == '"').to_string();
                if !m.contains_key(&kk) || matches!(kk.as_str(), "sni" | "servername" | "tls" | "network" | "transport") {
                    m.insert(kk, vv);
                }
            }
        }
    }
    if let Some(m) = cur { raw_nodes.push(m); }
    raw_nodes.iter().filter_map(classify_map).collect()
}

fn safe_b64_decode(s: &str) -> Option<String> {
    let cleaned = s.trim().replace('-', "+").replace('_', "/");
    let pad = (4 - (cleaned.len() % 4)) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(pad));
    let bytes = base64::engine::general_purpose::STANDARD.decode(padded).ok()?;
    Some(String::from_utf8_lossy(&bytes).to_string())
}

fn parse_share_link(line: &str) -> Option<ParsedNode> {
    let s = line.trim();
    let (scheme_raw, rest) = s.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme == "vmess" {
        let decoded = safe_b64_decode(rest)?;
        let v: Value = serde_json::from_str(&decoded).ok()?;
        let mut m = HashMap::new();
        m.insert("type".into(), "vmess".into());
        m.insert("name".into(), v.get("ps").and_then(|x| x.as_str()).unwrap_or("vmess").into());
        m.insert("server".into(), v.get("add").and_then(|x| x.as_str()).unwrap_or("").into());
        let port = v.get("port").map(|p| p.to_string().trim_matches('"').to_string()).unwrap_or_default();
        m.insert("port".into(), port);
        m.insert("network".into(), v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp").into());
        m.insert("tls".into(), v.get("tls").and_then(|x| x.as_str()).unwrap_or("").into());
        let sni = v.get("sni").or_else(|| v.get("host")).and_then(|x| x.as_str()).unwrap_or("");
        m.insert("sni".into(), sni.into());
        return classify_map(&m);
    }

    let (body_no_frag, frag) = rest.split_once('#').unwrap_or((rest, ""));
    let (authority_part, query_part) = body_no_frag.split_once('?').unwrap_or((body_no_frag, ""));
    let host_port = if let Some((_, hp)) = authority_part.rsplit_once('@') {
        hp.to_string()
    } else if scheme == "ss" {
        let dec = safe_b64_decode(authority_part)?;
        dec.rsplit_once('@')?.1.to_string()
    } else {
        authority_part.to_string()
    };
    let (host, port_s) = host_port.rsplit_once(':')?;
    let mut m = HashMap::new();
    m.insert("type".into(), scheme.clone());
    m.insert("name".into(), if frag.is_empty() { format!("{scheme}-{host}") } else { frag.to_string() });
    m.insert("server".into(), host.trim_matches(['[', ']']).into());
    m.insert("port".into(), port_s.into());

    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "type" | "transport" => { m.insert("network".into(), v.into()); }
                "security" => {
                    m.insert("security".into(), v.into());
                    if v == "tls" || v == "reality" { m.insert("tls".into(), "true".into()); }
                }
                "pbk" if !v.is_empty() => { m.insert("security".into(), "reality".into()); }
                "sni" | "peer" | "host" => { m.entry("sni".into()).or_insert_with(|| v.into()); }
                _ => {}
            }
        }
    }
    classify_map(&m)
}

pub async fn extract_nodes_from_text(text: &str, resolve_dns: bool) -> Value {
    let mut nodes = parse_clash_yaml(text);
    if nodes.is_empty() {
        let mut raw = text.trim().to_string();
        if !raw.contains("://") && raw.len() >= 16 {
            if let Some(dec) = safe_b64_decode(&raw) {
                if dec.contains("://") {
                    raw = dec;
                }
            }
        }
        for line in raw.lines() {
            if let Some(n) = parse_share_link(line) {
                nodes.push(n);
            }
        }
    }

    let src_ip = detect_physical_source_ip();
    let unique_hosts: BTreeSet<String> = nodes
        .iter()
        .filter(|n| !is_ipv4(&n.host))
        .map(|n| n.host.clone())
        .collect();
    let mut host_ips: HashMap<String, Vec<String>> = HashMap::new();
    if resolve_dns {
        for h in unique_hosts {
            let ips = resolve_ipv4_doh(&h, src_ip.as_deref()).await;
            host_ips.insert(h, ips);
        }
    }

    let mut tls_ips = BTreeSet::new();
    let mut nontls_ips = BTreeSet::new();
    let mut udp_ips = BTreeSet::new();
    let mut tls_ports = BTreeSet::new();
    let mut nontls_ports = BTreeSet::new();
    let mut udp_ports = BTreeSet::new();

    let mut enriched = Vec::new();
    for n in &nodes {
        let ips = if is_ipv4(&n.host) {
            vec![n.host.clone()]
        } else {
            host_ips.get(&n.host).cloned().unwrap_or_default()
        };
        match n.bucket.as_str() {
            "tls" => {
                for ip in &ips { tls_ips.insert(ip.clone()); }
                tls_ports.insert(n.port);
            }
            "udp" => {
                for ip in &ips { udp_ips.insert(ip.clone()); }
                udp_ports.insert(n.port);
            }
            _ => {
                for ip in &ips { nontls_ips.insert(ip.clone()); }
                nontls_ports.insert(n.port);
            }
        }
        enriched.push(json!({
            "name": n.name, "type": n.ptype, "host": n.host, "port": n.port,
            "transport": n.transport, "bucket": n.bucket, "probe_mode": n.probe_mode,
            "sni": n.sni, "network": n.network, "resolved_ips": ips,
        }));
    }

    json!({
        "total_nodes": enriched.len(),
        "counts": {
            "tls": nodes.iter().filter(|n| n.bucket == "tls").count(),
            "http": nodes.iter().filter(|n| n.bucket == "http").count(),
            "unknown_tcp": nodes.iter().filter(|n| n.bucket == "unknown").count(),
            "udp": nodes.iter().filter(|n| n.bucket == "udp").count(),
        },
        "ips": {
            "tls": tls_ips.into_iter().collect::<Vec<_>>(),
            "nontls": nontls_ips.into_iter().collect::<Vec<_>>(),
            "udp": udp_ips.into_iter().collect::<Vec<_>>(),
        },
        "ports": {
            "tls": tls_ports.into_iter().collect::<Vec<_>>(),
            "nontls": nontls_ports.into_iter().collect::<Vec<_>>(),
            "udp": udp_ports.into_iter().collect::<Vec<_>>(),
        },
        "nodes": enriched,
    })
}

pub fn apply_extracted_nodes(cfg: &mut ForgeConfig, root: &Path, extracted: &Value) -> Value {
    let lists_dir = root.join("state").join("lists");
    let _ = fs::create_dir_all(&lists_dir);
    let mut written = serde_json::Map::new();

    for (set_id, bkey, fname) in [
        ("primary-tls", "tls", "targets-tls.txt"),
        ("non-tls-tcp", "nontls", "targets-nontls.txt"),
        ("udp-quic", "udp", "targets-udp.txt"),
    ] {
        let ips: Vec<String> = extracted
            .pointer(&format!("/ips/{bkey}"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let fpath = lists_dir.join(fname);
        let mut content = format!("# Auto-generated by zapret-forge node extractor ({bkey}) - gitignored\n");
        if !ips.is_empty() {
            content.push_str(&ips.join("\n"));
            content.push('\n');
        }
        let _ = fs::write(&fpath, content.as_bytes());
        written.insert(set_id.into(), json!(ips.len()));

        let new_ports: Vec<u16> = extracted
            .pointer(&format!("/ports/{bkey}"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|p| p as u16)).collect())
            .unwrap_or_default();

        for s in &mut cfg.sets {
            if s.id == set_id {
                s.ipset_file = format!("state/lists/{fname}");
                if !new_ports.is_empty() {
                    let mut merged: BTreeSet<u16> = s
                        .ports
                        .split(',')
                        .filter_map(|p| p.trim().parse::<u16>().ok())
                        .collect();
                    for p in &new_ports {
                        merged.insert(*p);
                    }
                    s.ports = merged.into_iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
                }
            }
        }
    }
    Value::Object(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_clash_yaml_classification_and_zero_credential_retention() {
        let sample = r#"
proxies:
  - { name: HK-AnyTLS, type: anytls, server: 198.51.100.1, port: 38545, sni: example.com, password: secret-do-not-keep }
  - { name: CF-WS, type: vless, server: 198.51.100.2, port: 8880, network: ws, tls: false }
  - { name: Node-SS, type: ss, server: 198.51.100.3, port: 65000 }
  - { name: Node-Mieru-TCP, type: mieru, server: 198.51.100.4, port: 41004, transport: TCP }
  - { name: Node-Hy2, type: hysteria2, server: 198.51.100.5, port: 443 }
"#;
        let res = extract_nodes_from_text(sample, false).await;
        assert_eq!(res["total_nodes"], 5);
        assert_eq!(res["counts"]["tls"], 1);
        assert_eq!(res["counts"]["http"], 1);
        assert_eq!(res["counts"]["unknown_tcp"], 2);
        assert_eq!(res["counts"]["udp"], 1);
        assert!(!res.to_string().contains("secret-do-not-keep"));
    }
}
