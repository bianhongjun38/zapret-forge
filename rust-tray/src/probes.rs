//! Physical-NIC-bound multi-protocol active prober (TLS + SHA-256 cert pinning, HTTP/WS, Raw TCP, SOCKS5).

use crate::config::{has_unsafe_header_chars, CanaryTarget};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcpStream;
use tokio_rustls::TlsConnector;

fn is_virtual_ip(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    if addr.is_loopback() || addr.is_link_local() {
        return true;
    }
    // Clash / Mihomo / sing-box virtual TUN subnets
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    if o[0] == 172 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) && o[3] == 1 {
        return true;
    }
    false
}

fn select_physical_ip(candidates: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    // Prefer a non-virtual physical LAN/host IP that is not a .1 virtual bridge gateway
    if let Some(ip) = candidates.iter().find(|ip| !is_virtual_ip(**ip) && ip.octets()[3] != 1) {
        return Some(*ip);
    }
    if let Some(ip) = candidates.iter().find(|ip| !is_virtual_ip(**ip)) {
        return Some(*ip);
    }
    candidates.first().copied()
}

pub fn detect_physical_source_ip() -> Option<String> {
    let mut candidates: Vec<Ipv4Addr> = Vec::new();
    for probe in ["223.5.5.5:53", "114.114.114.114:53", "119.29.29.29:53"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if !candidates.contains(&ip) {
                        candidates.push(ip);
                    }
                }
            }
        }
    }
    // Enumerate local hostname IPv4 addresses as fallback when TUN owns the default route (198.18.0.0/15)
    for env_key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(host) = std::env::var(env_key) {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                if let Ok(addrs) = (trimmed, 0u16).to_socket_addrs() {
                    for sa in addrs {
                        if let SocketAddr::V4(v4) = sa {
                            let ip = *v4.ip();
                            if !candidates.contains(&ip) {
                                candidates.push(ip);
                            }
                        }
                    }
                }
            }
        }
    }
    select_physical_ip(&candidates).map(|ip| ip.to_string())
}

pub async fn connect_bound(
    host: &str,
    port: u16,
    timeout: Duration,
    src_ip: Option<&str>,
) -> Result<TokioTcpStream, String> {
    let target_ip: Ipv4Addr = if let Ok(ip) = host.trim().parse::<Ipv4Addr>() {
        ip
    } else {
        let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| "DNS_TIMEOUT".to_string())?
            .map_err(|e| format!("DNS_FAIL:{e}"))?;
        addrs
            .find_map(|sa| match sa.ip() {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .ok_or_else(|| "NO_IPV4".to_string())?
    };

    let src_v4 = src_ip.and_then(|s| s.parse::<Ipv4Addr>().ok());
    let std_stream = tokio::task::spawn_blocking(move || -> Result<TcpStream, String> {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| format!("SOCKET_ERR:{e}"))?;
        if let Some(local) = src_v4 {
            let _ = sock.bind(&SockAddr::from(SocketAddrV4::new(local, 0)));
        }
        let remote = SockAddr::from(SocketAddrV4::new(target_ip, port));
        sock.connect_timeout(&remote, timeout)
            .map_err(|e| format!("CONNECT_ERR:{e}"))?;
        let _ = sock.set_nodelay(true);
        let stream: TcpStream = sock.into();
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("NONBLOCK_ERR:{e}"))?;
        Ok(stream)
    })
    .await
    .map_err(|e| format!("JOIN_ERR:{e}"))??;

    TokioTcpStream::from_std(std_stream).map_err(|e| format!("TOKIO_TCP_ERR:{e}"))
}

#[derive(Debug)]
struct LeafPinVerifier {
    captured_fp: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for LeafPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if let Ok(mut guard) = self.captured_fp.lock() {
            *guard = Some(hex::encode(digest));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn build_pinning_connector(captured: Arc<Mutex<Option<String>>>) -> TlsConnector {
    let verifier = Arc::new(LeafPinVerifier { captured_fp: captured });
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

pub async fn probe_tls(
    host: &str,
    port: u16,
    sni: &str,
    expected_fp: &str,
    timeout: Duration,
    src_ip: Option<&str>,
) -> Value {
    let t0 = Instant::now();
    let stream = match connect_bound(host, port, timeout, src_ip).await {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false, "state": "SYN_TIMEOUT", "mode": "tls",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": format!("SYN_TIMEOUT:{e}"),
            });
        }
    };

    let sni_target = if sni.trim().is_empty() { host.trim() } else { sni.trim() };
    let server_name = match ServerName::try_from(sni_target.to_string()) {
        Ok(sn) => sn,
        Err(_) => ServerName::try_from("example.com".to_string()).unwrap(),
    };

    let captured = Arc::new(Mutex::new(None));
    let connector = build_pinning_connector(captured.clone());
    match tokio::time::timeout(timeout, connector.connect(server_name, stream)).await {
        Ok(Ok(tls_stream)) => {
            let rtt_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
            let fp = captured.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
            let tls_ver = tls_stream
                .get_ref()
                .1
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default();
            let exp_clean = expected_fp.replace(':', "").to_ascii_lowercase();
            if !exp_clean.is_empty() && fp.to_ascii_lowercase() != exp_clean {
                return json!({
                    "ok": false, "state": "CERT_MISMATCH", "mode": "tls", "rtt_ms": rtt_ms,
                    "error": format!("CERT_MISMATCH({})", &fp[..fp.len().min(16)]),
                    "cert_sha256": fp,
                });
            }
            json!({
                "ok": true, "state": "OK", "mode": "tls", "rtt_ms": rtt_ms,
                "error": "", "tls_version": tls_ver, "cert_sha256": fp,
            })
        }
        Ok(Err(e)) => json!({
            "ok": false, "state": "DPI_FAIL", "mode": "tls",
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": format!("TLS_FAIL:{e}"),
        }),
        Err(_) => json!({
            "ok": false, "state": "DPI_FAIL", "mode": "tls",
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": "TLS_TIMEOUT",
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_http(
    host: &str,
    port: u16,
    http_host: &str,
    path: &str,
    ws_upgrade: bool,
    prepend_crlf: bool,
    timeout: Duration,
    src_ip: Option<&str>,
) -> Value {
    let t0 = Instant::now();
    let hdr_host = if http_host.trim().is_empty() { host.trim() } else { http_host.trim() };
    let clean_path = if path.trim().is_empty() { "/" } else { path.trim() };
    if has_unsafe_header_chars(hdr_host) || has_unsafe_header_chars(clean_path) {
        return json!({
            "ok": false, "state": "DPI_FAIL", "mode": "http",
            "rtt_ms": 0.0, "error": "INVALID_HEADER_CHARS",
        });
    }

    let mut stream = match connect_bound(host, port, timeout, src_ip).await {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false, "state": "SYN_TIMEOUT", "mode": "http",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": format!("SYN_TIMEOUT:{e}"),
            });
        }
    };

    let prefix = if prepend_crlf { "\r\n" } else { "" };
    let req = if ws_upgrade {
        format!(
            "{prefix}GET {clean_path} HTTP/1.1\r\nHost: {hdr_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        )
    } else {
        format!(
            "{prefix}GET {clean_path} HTTP/1.1\r\nHost: {hdr_host}\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        )
    };

    if let Err(e) = tokio::time::timeout(timeout, stream.write_all(req.as_bytes())).await {
        return json!({
            "ok": false, "state": "DPI_FAIL", "mode": "http",
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": format!("HTTP_WRITE_TIMEOUT:{e}"),
        });
    }
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            return json!({
                "ok": false, "state": "DPI_FAIL", "mode": "http",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": format!("HTTP_READ_ERR:{e}"),
            });
        }
        Err(_) => {
            return json!({
                "ok": false, "state": "DPI_FAIL", "mode": "http",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": "HTTP_READ_TIMEOUT",
            });
        }
    };

    let rtt_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
    if n == 0 {
        return json!({"ok": false, "state": "DPI_FAIL", "mode": "http", "rtt_ms": rtt_ms, "error": "EMPTY_EOF"});
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let status_line = text.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if matches!(code, 301 | 302 | 307) {
        for line in text.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    let loc = v.trim().to_ascii_lowercase();
                    if ["captive", "portal", "block", "warning", "172.", "10."]
                        .iter()
                        .any(|kw| loc.contains(kw))
                    {
                        return json!({
                            "ok": false, "state": "DPI_FAIL", "mode": "http", "rtt_ms": rtt_ms,
                            "status_code": code, "error": format!("DPI_REDIRECT:{}", &loc[..loc.len().min(80)]),
                        });
                    }
                }
            }
        }
    }

    let ok = if ws_upgrade { code == 101 } else { (100..500).contains(&code) };
    let err = if ok {
        String::new()
    } else if ws_upgrade {
        format!("WS_STATUS_{code}")
    } else {
        format!("HTTP_STATUS_{code}")
    };
    json!({
        "ok": ok, "state": if ok { "OK" } else { "DPI_FAIL" }, "mode": "http",
        "rtt_ms": rtt_ms, "status_code": code, "error": err,
    })
}

pub async fn probe_tcp_raw(host: &str, port: u16, timeout: Duration, src_ip: Option<&str>) -> Value {
    let t0 = Instant::now();
    let mut stream = match connect_bound(host, port, timeout, src_ip).await {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false, "state": "SYN_TIMEOUT", "mode": "tcp",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": format!("SYN_TIMEOUT:{e}"),
            });
        }
    };
    let connect_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
    let mut probe_bytes = [0u8; 32];
    for (i, b) in probe_bytes.iter_mut().enumerate() {
        *b = ((i * 73 + 41) & 0xFF) as u8;
    }
    if let Err(e) = stream.write_all(&probe_bytes).await {
        return json!({
            "ok": false, "state": "DPI_FAIL", "mode": "tcp",
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": format!("TCP_WRITE_ERR:{e}"),
        });
    }
    let mut buf = [0u8; 64];
    if let Ok(Err(e)) = tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await {
        if e.kind() == std::io::ErrorKind::ConnectionReset {
            return json!({
                "ok": false, "state": "DPI_FAIL", "mode": "tcp",
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": format!("TCP_DPI_RST:{e}"),
            });
        }
    }
    json!({"ok": true, "state": "OK", "mode": "tcp", "rtt_ms": connect_ms, "error": ""})
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_socks5(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    mode: &str,
    sni: &str,
    expected_fp: &str,
    http_host: &str,
    timeout: Duration,
) -> Value {
    let t0 = Instant::now();
    let mut stream = match tokio::time::timeout(timeout, TokioTcpStream::connect((proxy_host, proxy_port))).await {
        Ok(Ok(s)) => s,
        _ => {
            return json!({
                "ok": false, "mode": format!("socks5+{mode}"),
                "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                "error": "SOCKS5_UNREACHABLE",
            });
        }
    };

    if stream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
        return json!({"ok": false, "mode": format!("socks5+{mode}"), "rtt_ms": 0.0, "error": "SOCKS5_GREET_WRITE"});
    }
    let mut greet = [0u8; 2];
    if tokio::time::timeout(timeout, stream.read_exact(&mut greet)).await.is_err() || greet != [0x05, 0x00] {
        return json!({"ok": false, "mode": format!("socks5+{mode}"), "rtt_ms": 0.0, "error": "SOCKS5_AUTH_FAIL"});
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = target_host.as_bytes();
        if hb.len() > 255 {
            return json!({"ok": false, "mode": format!("socks5+{mode}"), "rtt_ms": 0.0, "error": "HOST_TOO_LONG"});
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    if stream.write_all(&req).await.is_err() {
        return json!({"ok": false, "mode": format!("socks5+{mode}"), "rtt_ms": 0.0, "error": "SOCKS5_CONNECT_WRITE"});
    }
    let mut rep = [0u8; 10];
    if tokio::time::timeout(timeout, stream.read_exact(&mut rep)).await.is_err() || rep[1] != 0x00 {
        return json!({
            "ok": false, "mode": format!("socks5+{mode}"),
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": format!("SOCKS5_CONNECT_FAIL:{}", rep[1]),
        });
    }

    if mode == "tls" {
        let sni_target = if sni.trim().is_empty() { target_host } else { sni.trim() };
        let sn = ServerName::try_from(sni_target.to_string())
            .unwrap_or_else(|_| ServerName::try_from("example.com".to_string()).unwrap());
        let captured = Arc::new(Mutex::new(None));
        let conn = build_pinning_connector(captured.clone());
        match tokio::time::timeout(timeout, conn.connect(sn, stream)).await {
            Ok(Ok(_)) => {
                let rtt_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
                let fp = captured.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
                let exp = expected_fp.replace(':', "").to_ascii_lowercase();
                if !exp.is_empty() && fp.to_ascii_lowercase() != exp {
                    return json!({"ok": false, "mode": "socks5+tls", "rtt_ms": rtt_ms, "error": "CERT_MISMATCH"});
                }
                json!({"ok": true, "mode": "socks5+tls", "rtt_ms": rtt_ms, "error": ""})
            }
            _ => json!({"ok": false, "mode": "socks5+tls", "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0), "error": "SOCKS5_TLS_FAIL"}),
        }
    } else if mode == "http" {
        let hdr = if http_host.trim().is_empty() { target_host } else { http_host.trim() };
        if has_unsafe_header_chars(hdr) {
            return json!({"ok": false, "mode": "socks5+http", "rtt_ms": 0.0, "error": "INVALID_HEADER_CHARS"});
        }
        let http_req = format!("GET / HTTP/1.1\r\nHost: {hdr}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(http_req.as_bytes()).await;
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(timeout, stream.read(&mut buf))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0);
        let ok = buf[..n].starts_with(b"HTTP/");
        json!({
            "ok": ok, "mode": "socks5+http",
            "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
            "error": if ok { "" } else { "BAD_HTTP" },
        })
    } else {
        let connect_ms = round1(t0.elapsed().as_secs_f64() * 1000.0);
        let mut probe_bytes = [0u8; 32];
        for (i, b) in probe_bytes.iter_mut().enumerate() {
            *b = ((i * 73 + 41) & 0xFF) as u8;
        }
        let _ = stream.write_all(&probe_bytes).await;
        let mut buf = [0u8; 64];
        if let Ok(Err(e)) = tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await {
            if e.kind() == std::io::ErrorKind::ConnectionReset {
                return json!({
                    "ok": false, "mode": "socks5+tcp",
                    "rtt_ms": round1(t0.elapsed().as_secs_f64() * 1000.0),
                    "error": format!("TCP_DPI_RST:{e}"),
                });
            }
        }
        json!({"ok": true, "mode": "socks5+tcp", "rtt_ms": connect_ms, "error": ""})
    }
}

pub async fn probe_canary(canary: &CanaryTarget, src_ip: Option<&str>) -> Value {
    let host = canary.host.trim();
    if host.is_empty() {
        return json!({"ok": false, "state": "DPI_FAIL", "mode": canary.probe_mode, "rtt_ms": 0.0, "error": "EMPTY_HOST"});
    }
    let mut res = match canary.probe_mode.as_str() {
        "tls" => probe_tls(host, canary.port, &canary.sni, &canary.expected_cert_sha256, Duration::from_millis(4500), src_ip).await,
        "http" => {
            probe_http(
                host,
                canary.port,
                &canary.http_host,
                &canary.http_path,
                canary.ws_upgrade,
                canary.prepend_crlf,
                Duration::from_secs(4),
                src_ip,
            )
            .await
        }
        _ => probe_tcp_raw(host, canary.port, Duration::from_millis(3500), src_ip).await,
    };
    if let Some(obj) = res.as_object_mut() {
        obj.insert("id".into(), Value::String(if canary.id.is_empty() { format!("{host}:{}", canary.port) } else { canary.id.clone() }));
        obj.insert("name".into(), Value::String(if canary.name.is_empty() { format!("{host}:{}", canary.port) } else { canary.name.clone() }));
        obj.insert("host".into(), Value::String(host.to_string()));
        obj.insert("port".into(), json!(canary.port));
    }
    res
}

pub fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_probe_http_rejects_crlf() {
        let r = probe_http("127.0.0.1", 1, "evil.com\r\nX-Bad: 1", "/", false, false, Duration::from_millis(200), None).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["error"], "INVALID_HEADER_CHARS");
    }

    #[test]
    fn test_select_physical_ip_skips_clash_tun() {
        let tun = Ipv4Addr::new(198, 18, 0, 1);
        let bridge = Ipv4Addr::new(192, 168, 56, 1);
        let lan = Ipv4Addr::new(10, 20, 30, 40);
        assert!(is_virtual_ip(tun));
        assert!(!is_virtual_ip(lan));
        assert_eq!(select_physical_ip(&[tun, bridge, lan]), Some(lan));
        assert_eq!(select_physical_ip(&[tun, bridge]), Some(bridge));
    }
}
