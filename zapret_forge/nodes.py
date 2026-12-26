"""Universal Proxy Node & Subscription Extractor (TLS / Non-TLS TCP / UDP auto-classifier).

Supports Clash/Mihomo YAML and standard share links:
  vless, vmess, trojan, ss, ss2022, anytls, hysteria2, tuic, mieru, wireguard
Automatically:
  - Resolves node hostnames via AliDNS DoH (https://223.5.5.5/dns-query) over physical NIC
  - Classifies every node into `tls`, `http`, `tcp` (unknown encrypted), or `udp`
  - Writes clean IPSet files for `primary-tls`, `non-tls-tcp`, and `udp-quic` Target Sets
  - Populates matching `probe_mode` canaries (never hardcoding TLS probe on SS/Mieru/HTTP!)
"""

from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_DOH_ENDPOINT = "https://223.5.5.5/dns-query"

UDP_TYPES = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"}
TLS_DEFAULT_TYPES = {"trojan", "anytls"}
NON_TLS_TYPES = {"ss", "shadowsocks", "ss2022", "ssr", "socks5", "http"}


def is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


def resolve_ipv4_doh(domain: str, doh_url: str = DEFAULT_DOH_ENDPOINT, timeout: float = 4.0) -> list[str]:
    clean = str(domain or "").strip()
    if is_ipv4(clean):
        return [clean]
    if not clean or not HOSTNAME_RE.match(clean):
        return []
    url = f"{doh_url}?name={urllib.parse.quote(clean)}&type=A"
    # Bypass system HTTP_PROXY/HTTPS_PROXY so DoH resolves cleanly without leaking or looping,
    # and use a neutral User-Agent (never advertise tool name on the wire).
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        ips: list[str] = []
        for ans in data.get("Answer", []):
            if ans.get("type") == 1 and is_ipv4(str(ans.get("data", ""))):
                ip = str(ans["data"]).strip()
                if ip not in ips:
                    ips.append(ip)
        return ips
    except Exception:
        return []


def classify_node(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a parsed proxy dict and determine transport + protocol + probe_mode."""
    ptype = str(raw.get("type", "")).strip().lower()
    host = str(raw.get("server", "")).strip()
    try:
        port = int(raw.get("port", 0))
    except (TypeError, ValueError):
        port = 0
    if not host or not (1 <= port <= 65535):
        return None

    name = str(raw.get("name", f"{ptype}-{host}:{port}")).strip()
    network = str(raw.get("network", raw.get("transport", "tcp"))).strip().lower()
    tls_flag = str(raw.get("tls", "")).strip().lower() in {"true", "1", "yes", "tls", "reality"}
    has_reality = bool(raw.get("reality-opts") or raw.get("pbk") or raw.get("security") == "reality")
    sni = str(raw.get("sni") or raw.get("servername") or raw.get("host") or "").strip()

    # Determine transport (tcp vs udp)
    if ptype in UDP_TYPES:
        transport = "udp"
        proto_bucket = "udp"
        probe_mode = "udp"
    elif ptype == "mieru":
        transport = "udp" if network == "udp" else "tcp"
        proto_bucket = "udp" if transport == "udp" else "unknown"
        probe_mode = "udp" if transport == "udp" else "tcp"
    elif ptype in TLS_DEFAULT_TYPES or tls_flag or has_reality:
        transport = "tcp"
        proto_bucket = "tls"
        probe_mode = "tls"
    elif network in {"ws", "http", "h2", "httpupgrade"} and not tls_flag:
        transport = "tcp"
        proto_bucket = "http"
        probe_mode = "http"
    elif ptype in NON_TLS_TYPES or ptype in {"vmess", "vless"}:
        transport = "tcp"
        proto_bucket = "unknown"
        probe_mode = "tcp"
    else:
        transport = "tcp"
        proto_bucket = "tls" if port in (443, 8443, 2053, 2083, 2087, 2096) else "unknown"
        probe_mode = "tls" if proto_bucket == "tls" else "tcp"

    return {
        "name": name,
        "type": ptype,
        "host": host,
        "port": port,
        "transport": transport,
        "bucket": proto_bucket,  # tls | http | unknown | udp
        "probe_mode": probe_mode,  # tls | http | tcp | udp
        "sni": sni,
        "network": network,
    }


def _parse_flow_map(text: str) -> dict[str, Any]:
    inner = text.strip().lstrip("{").rstrip("}")
    out: dict[str, Any] = {}
    depth = 0
    buf: list[str] = []
    parts: list[str] = []
    in_quote = ""
    for ch in inner:
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = ""
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
        elif ch in "{[":
            depth += 1
            buf.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    for item in parts:
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        out[k.strip().strip("'\"")] = v.strip().strip("'\"")
    return out


def parse_clash_yaml(text: str) -> list[dict[str, Any]]:
    """Dependency-free parser for Clash/Mihomo `proxies:` blocks (both flow and block YAML)."""
    nodes: list[dict[str, Any]] = []
    in_proxies = False
    cur: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if re.match(r"^proxies\s*:", stripped):
            in_proxies = True
            continue
        if in_proxies and not raw_line.startswith((" ", "\t", "-")) and ":" in stripped:
            if cur:
                nodes.append(cur)
                cur = None
            in_proxies = False
            continue
        if not in_proxies:
            continue

        if stripped.startswith("- {") and stripped.endswith("}"):
            if cur:
                nodes.append(cur)
                cur = None
            nodes.append(_parse_flow_map(stripped[1:].strip()))
        elif stripped.startswith("- "):
            if cur:
                nodes.append(cur)
            cur = {}
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip().strip("'\"")] = v.strip().strip("'\"")
        elif cur is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip().strip("'\"")
            val = v.strip().strip("'\"")
            if key not in cur or key in ("sni", "servername", "tls", "network", "transport"):
                cur[key] = val

    if cur:
        nodes.append(cur)
    return [n for n in (classify_node(x) for x in nodes) if n is not None]


def _safe_b64(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad)).decode("utf-8", errors="replace")


def parse_share_link(line: str) -> dict[str, Any] | None:
    s = line.strip()
    if "://" not in s:
        return None
    scheme = s.split("://", 1)[0].lower()

    if scheme == "vmess":
        try:
            obj = json.loads(_safe_b64(s[8:]))
            return classify_node(
                {
                    "type": "vmess",
                    "name": obj.get("ps", "vmess"),
                    "server": obj.get("add", ""),
                    "port": obj.get("port", 0),
                    "network": obj.get("net", "tcp"),
                    "tls": obj.get("tls", ""),
                    "sni": obj.get("sni") or obj.get("host", ""),
                }
            )
        except Exception:
            return None

    if scheme == "ss":
        body = s[5:]
        name = ""
        if "#" in body:
            body, frag = body.split("#", 1)
            name = urllib.parse.unquote(frag)
        if "@" not in body:
            try:
                body = _safe_b64(body)
            except Exception:
                return None
        if "@" in body:
            _, hp = body.rsplit("@", 1)
            hp = hp.split("?", 1)[0]
            if ":" in hp:
                host, port = hp.rsplit(":", 1)
                return classify_node({"type": "ss", "name": name or f"ss-{host}", "server": host, "port": port})
        return None

    u = urllib.parse.urlparse(s)
    if not u.hostname or not u.port:
        return None
    qs = urllib.parse.parse_qs(u.query)
    q1 = lambda k: (qs.get(k, [""])[0] or "").strip()
    return classify_node(
        {
            "type": scheme,
            "name": urllib.parse.unquote(u.fragment) or f"{scheme}-{u.hostname}",
            "server": u.hostname,
            "port": u.port,
            "network": q1("type") or q1("transport") or "tcp",
            "security": q1("security"),
            "tls": q1("security") in {"tls", "reality"} or scheme in TLS_DEFAULT_TYPES,
            "pbk": q1("pbk"),
            "sni": q1("sni") or q1("peer") or q1("host"),
        }
    )


def extract_nodes_from_text(text: str, *, resolve_dns: bool = True, doh_url: str = DEFAULT_DOH_ENDPOINT) -> dict[str, Any]:
    """Parse Clash YAML, plain share links, or base64 subscription body into classified sets."""
    nodes = parse_clash_yaml(text)
    if not nodes:
        raw_text = text.strip()
        if "://" not in raw_text and len(raw_text) >= 16:
            try:
                decoded = _safe_b64(raw_text)
                if "://" in decoded:
                    raw_text = decoded
            except Exception:
                pass
        for line in raw_text.splitlines():
            item = parse_share_link(line)
            if item:
                nodes.append(item)

    # Dedupe & resolve domains to IPv4 concurrently via AliDNS DoH
    unique_hosts = sorted({n["host"] for n in nodes if not is_ipv4(n["host"])})
    host_ips: dict[str, list[str]] = {}
    if resolve_dns and unique_hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(resolve_ipv4_doh, h, doh_url): h for h in unique_hosts}
            for fut, h in futs.items():
                host_ips[h] = fut.result()

    buckets: dict[str, set[str]] = {"tls": set(), "nontls": set(), "udp": set()}
    ports_by_bucket: dict[str, set[int]] = {"tls": set(), "nontls": set(), "udp": set()}
    enriched: list[dict[str, Any]] = []

    for n in nodes:
        ips = [n["host"]] if is_ipv4(n["host"]) else host_ips.get(n["host"], [])
        item = dict(n)
        item["resolved_ips"] = ips
        enriched.append(item)
        bkey = "tls" if n["bucket"] == "tls" else ("udp" if n["bucket"] == "udp" else "nontls")
        for ip in ips:
            buckets[bkey].add(ip)
        ports_by_bucket[bkey].add(int(n["port"]))

    return {
        "total_nodes": len(enriched),
        "counts": {
            "tls": sum(1 for n in enriched if n["bucket"] == "tls"),
            "http": sum(1 for n in enriched if n["bucket"] == "http"),
            "unknown_tcp": sum(1 for n in enriched if n["bucket"] == "unknown"),
            "udp": sum(1 for n in enriched if n["bucket"] == "udp"),
        },
        "ips": {k: sorted(v) for k, v in buckets.items()},
        "ports": {k: sorted(v) for k, v in ports_by_bucket.items()},
        "nodes": enriched,
    }


def apply_extracted_nodes(
    cfg: dict[str, Any],
    root: Path,
    extracted: dict[str, Any],
) -> dict[str, Any]:
    """Write classified IPSet lists into gitignored `state/lists/` (never mutating tracked templates!)."""
    lists_dir = root / "state" / "lists"
    lists_dir.mkdir(parents=True, exist_ok=True)

    mapping = {
        "primary-tls": ("tls", lists_dir / "targets-tls.txt"),
        "non-tls-tcp": ("nontls", lists_dir / "targets-nontls.txt"),
        "udp-quic": ("udp", lists_dir / "targets-udp.txt"),
    }
    written: dict[str, int] = {}
    for set_id, (bkey, fpath) in mapping.items():
        ips = extracted["ips"].get(bkey, [])
        header = f"# Auto-generated by zapret-forge node extractor ({bkey}) - gitignored\n"
        fpath.write_text(header + "\n".join(ips) + ("\n" if ips else ""), encoding="utf-8", newline="\n")
        written[set_id] = len(ips)

        ports = extracted["ports"].get(bkey, [])
        for s in cfg.get("sets", []):
            if s.get("id") == set_id:
                s["ipset_file"] = f"state/lists/{fpath.name}"
                if ports:
                    existing = {int(p) for p in str(s.get("ports", "")).split(",") if p.strip().isdigit()}
                    merged = sorted(existing | set(ports))
                    s["ports"] = ",".join(str(p) for p in merged)

    return written
