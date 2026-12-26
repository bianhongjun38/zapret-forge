"""Privacy redaction, IP/secret scrubbing, safe diagnostic export, and Git leak auditor.

Ensures personal VPS IPs, local campus LAN IPs, custom proxy domains/SNIs, local Windows
user paths, proxy credentials (UUIDs/passwords/tokens), and cert fingerprints are NEVER
leaked in screenshots, exported diagnostics, logs, or Git commits.
"""

from __future__ import annotations

import copy
import ipaddress
import os
import re
import subprocess
from pathlib import Path
from typing import Any

# Well-known public infrastructure IPs that are safe to leave readable in diagnostics/docs
WELL_KNOWN_PUBLIC_IPS: frozenset[str] = frozenset(
    {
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
    }
)

# Public benchmark/documentation domains safe to keep readable
WELL_KNOWN_SAFE_DOMAINS: frozenset[str] = frozenset(
    {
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
    }
)

# RFC 5737 documentation/test networks + RFC 1918/loopback/link-local/CGNAT generic networks
DOC_AND_META_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

# Official Cloudflare public IPv4 ranges (safe in config/cf-official-ranges.txt & tests)
CLOUDFLARE_NETS = (
    ipaddress.IPv4Network("173.245.48.0/20"),
    ipaddress.IPv4Network("103.21.244.0/22"),
    ipaddress.IPv4Network("103.22.200.0/22"),
    ipaddress.IPv4Network("103.31.4.0/22"),
    ipaddress.IPv4Network("141.101.64.0/18"),
    ipaddress.IPv4Network("108.162.192.0/18"),
    ipaddress.IPv4Network("190.93.240.0/20"),
    ipaddress.IPv4Network("188.114.96.0/20"),
    ipaddress.IPv4Network("197.234.240.0/22"),
    ipaddress.IPv4Network("198.41.128.0/17"),
    ipaddress.IPv4Network("162.158.0.0/15"),
    ipaddress.IPv4Network("104.16.0.0/13"),
    ipaddress.IPv4Network("104.24.0.0/14"),
    ipaddress.IPv4Network("172.64.0.0/13"),
    ipaddress.IPv4Network("131.0.72.0/22"),
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHARE_CRED_RE = re.compile(
    r"\b(vless|vmess|trojan|ss|ss2022|anytls|hysteria2|hy2|tuic|socks5|http|https)://([^@\s/]+)@",
    re.IGNORECASE,
)
KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|uuid|token|pbk|short[_-]?id|auth|api[_-]?key|expected_cert_sha256|cert_sha256)"
    r"(\s*[:=]\s*['\"]?)([^\s,\"'}\]]+)"
)
WIN_USER_PATH_RE = re.compile(r"(?i)([A-Za-z]:\\(?:Users|user)\\)([^\\\s\"']+)")
SENSITIVE_KEYS = frozenset(
    {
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
    }
)
IP_FIELD_KEYS = frozenset({"host", "ip", "physical_source_ip", "listen_host"})
DOMAIN_FIELD_KEYS = frozenset({"sni", "http_host", "ws_host", "servername"})
PATH_FIELD_KEYS = frozenset({"config_path", "exe", "status_file", "path", "pool_file", "ipset_file", "hostlist_file"})


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def mask_ip(ip: str, *, preserve_well_known: bool = True) -> str:
    """Mask an IPv4 address into `a.b.*.*` while keeping loopback and optional well-known DNS."""
    s = str(ip or "").strip()
    if not s or s in ("127.0.0.1", "localhost", "::1"):
        return s
    if preserve_well_known and s in WELL_KNOWN_PUBLIC_IPS:
        return s
    try:
        addr = ipaddress.IPv4Address(s)
    except ValueError:
        return s
    if addr.is_loopback:
        return s
    octets = s.split(".")
    return f"{octets[0]}.{octets[1]}.*.*"


def mask_domain(domain: str) -> str:
    """Mask custom user domains/SNIs while leaving well-known public test domains intact."""
    s = str(domain or "").strip()
    if not s:
        return s
    low = s.lower()
    if low in WELL_KNOWN_SAFE_DOMAINS:
        return s
    if is_valid_ipv4(s):
        return mask_ip(s)
    parts = s.split(".")
    if len(parts) < 2:
        return s[:1] + "***"
    tld = parts[-1]
    body = parts[-2]
    masked_body = (body[0] + "***" + body[-1]) if len(body) > 2 else "***"
    prefix = "***." if len(parts) > 2 else ""
    return f"{prefix}{masked_body}.{tld}"


def mask_path(raw: str, root: Path | None = None) -> str:
    """Mask local absolute paths so Windows usernames and directory layouts never leak.

    Clean workspace-relative paths (e.g. `state/lists/targets-tls.txt`) carry no PII
    and are preserved so Target Set editors continue functioning cleanly in Privacy Mode.
    """
    s = str(raw or "").strip()
    if not s:
        return s
    is_abs = bool(re.match(r"^[A-Za-z]:[\\/]", s)) or s.startswith("/")
    if not is_abs and ".." not in Path(s).parts:
        return s
    if root is not None:
        try:
            rel = Path(s).resolve().relative_to(root.resolve())
            return f"<REPO>/{rel.as_posix()}"
        except Exception:
            pass
    s_clean = WIN_USER_PATH_RE.sub(r"\1<REDACTED>", s)
    if re.match(r"^[A-Za-z]:[\\/]", s_clean) or s_clean.startswith("/"):
        return f"<LOCAL>/{Path(s_clean).name}"
    return s_clean


def redact_secrets_text(text: str, *, mask_ips: bool = False) -> str:
    """Scrub share-link credentials, secret KV pairs, Windows usernames, and optional IPs."""
    if not text:
        return ""
    out = SHARE_CRED_RE.sub(r"\1://<REDACTED>@", text)

    def _kv_sub(m: re.Match[str]) -> str:
        val = m.group(3)
        if val.upper().startswith("CHANGE_ME") or val in ("<REDACTED>", "none", "null", "false", "true"):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}<REDACTED>"

    out = KV_SECRET_RE.sub(_kv_sub, out)
    out = WIN_USER_PATH_RE.sub(r"\1<REDACTED>", out)
    if mask_ips:
        out = IPV4_RE.sub(lambda m: mask_ip(m.group(0)), out)
    return out


def sanitize_data(obj: Any, *, root: Path | None = None) -> Any:
    """Deep-copy and privacy-sanitize any JSON-serializable object for display or safe export."""
    return _sanitize_walk(copy.deepcopy(obj), root=root, key_hint="")


def _sanitize_walk(obj: Any, *, root: Path | None, key_hint: str) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in SENSITIVE_KEYS:
                out[k] = "<REDACTED>" if v else ""
            elif kl == "target" and isinstance(v, str) and ":" in v:
                h, p = v.rsplit(":", 1)
                out[k] = f"{mask_ip(h) if is_valid_ipv4(h) else mask_domain(h)}:{p}"
            elif kl in ("compiled_winws2_preview", "raw_filter", "stderr_tail", "note", "error") and isinstance(v, str):
                masked = redact_secrets_text(v, mask_ips=True)
                if root is not None:
                    masked = masked.replace(str(root), "<REPO>").replace(str(root).replace("\\", "/"), "<REPO>")
                out[k] = masked
            else:
                out[k] = _sanitize_walk(v, root=root, key_hint=kl)
        return out
    if isinstance(obj, list):
        return [_sanitize_walk(item, root=root, key_hint=key_hint) for item in obj]
    if isinstance(obj, str):
        if key_hint in IP_FIELD_KEYS:
            return mask_ip(obj) if is_valid_ipv4(obj) else mask_domain(obj)
        if key_hint in DOMAIN_FIELD_KEYS:
            return mask_domain(obj)
        if key_hint in PATH_FIELD_KEYS:
            return mask_path(obj, root=root)
        return redact_secrets_text(obj, mask_ips=True)
    return obj


def _is_safe_repo_ip(ip_str: str) -> bool:
    if ip_str in WELL_KNOWN_PUBLIC_IPS:
        return True
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True
    if any(addr in net for net in DOC_AND_META_NETS):
        return True
    if any(addr in net for net in CLOUDFLARE_NETS):
        return True
    # Standard CIDR base addresses like 10.0.0.0, 172.16.0.0, 192.168.0.0, 100.64.0.0 in exclude lists
    if ip_str in {"10.0.0.0", "172.16.0.0", "172.18.0.0", "172.19.0.0", "192.168.0.0", "100.64.0.0", "255.255.255.255"}:
        return True
    return False


FORBIDDEN_TRACKED_PATTERNS = (
    re.compile(r"^config/forge\.json$", re.IGNORECASE),
    re.compile(r"^config/.*\.local\.", re.IGNORECASE),
    re.compile(r"^state/", re.IGNORECASE),
    re.compile(r"^logs/", re.IGNORECASE),
    re.compile(r"\.(exe|dll|sys|key|pem|pfx|p12)$", re.IGNORECASE),
)

UUID_LITERAL_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")


def audit_repo_privacy(repo_root: str | Path, *, staged_only: bool = False) -> dict[str, Any]:
    """Audit tracked (or staged) Git files for private IP leaks, secrets, user paths, or mojibake."""
    root = Path(repo_root).resolve()
    git_cmd = ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"] if staged_only else ["git", "-C", str(root), "ls-files"]
    try:
        res = subprocess.run(git_cmd, capture_output=True, text=True, timeout=10, check=False)
        rel_files = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except OSError:
        rel_files = []

    findings: list[dict[str, Any]] = []
    scanned = 0
    for rel in rel_files:
        rel_posix = rel.replace("\\", "/")
        for pat in FORBIDDEN_TRACKED_PATTERNS:
            if pat.search(rel_posix):
                findings.append({"file": rel_posix, "severity": "HIGH", "kind": "FORBIDDEN_FILE", "detail": "Private/binary file must not be tracked in Git"})
        fpath = root / rel
        if not fpath.is_file():
            continue
        scanned += 1
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")

        # 1. Control chars / replacement char mojibake
        if CONTROL_CHAR_RE.search(text):
            findings.append({"file": rel_posix, "severity": "HIGH", "kind": "MOJIBAKE_OR_CTRL", "detail": "Contains control character or U+FFFD replacement char"})

        # 2. Private / personal IPv4 literals
        for lineno, line in enumerate(text.splitlines(), start=1):
            for ip in IPV4_RE.findall(line):
                if not _is_safe_repo_ip(ip):
                    findings.append({
                        "file": rel_posix,
                        "line": lineno,
                        "severity": "HIGH",
                        "kind": "PRIVATE_IP_LEAK",
                        "detail": f"Unexpected non-doc IPv4 literal: {mask_ip(ip)}",
                    })
            if SHARE_CRED_RE.search(line) and "CHANGE_ME" not in line and "<REDACTED>" not in line:
                findings.append({
                    "file": rel_posix,
                    "line": lineno,
                    "severity": "CRITICAL",
                    "kind": "SHARE_LINK_SECRET",
                    "detail": "Possible proxy share-link credential",
                })
            if UUID_LITERAL_RE.search(line):
                findings.append({
                    "file": rel_posix,
                    "line": lineno,
                    "severity": "HIGH",
                    "kind": "UUID_LEAK",
                    "detail": "Possible real UUID literal in tracked file",
                })
            if WIN_USER_PATH_RE.search(line) and "privacy.py" not in rel_posix and "test_forge.py" not in rel_posix:
                findings.append({
                    "file": rel_posix,
                    "line": lineno,
                    "severity": "MEDIUM",
                    "kind": "USER_PATH_LEAK",
                    "detail": "Hardcoded Windows user directory path",
                })

    return {
        "ok": len(findings) == 0,
        "staged_only": staged_only,
        "files_scanned": scanned,
        "finding_count": len(findings),
        "findings": findings,
    }


def install_git_precommit_hook(repo_root: str | Path) -> Path:
    """Install a local Git pre-commit hook that blocks accidental IP/secret commits."""
    root = Path(repo_root).resolve()
    hooks_dir = root / ".git" / "hooks"
    if not hooks_dir.exists():
        raise FileNotFoundError(f"Git hooks directory not found: {hooks_dir}")
    hook_path = hooks_dir / "pre-commit"
    script = (
        "#!/bin/sh\n"
        "# Auto-installed by zapret-forge privacy guard\n"
        "python forge.py privacy-audit --staged\n"
        "status=$?\n"
        "if [ $status -ne 0 ]; then\n"
        "  echo '[zapret-forge] Commit blocked: privacy audit detected potential IP/secret leak.'\n"
        "  exit 1\n"
        "fi\n"
    )
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass
    return hook_path
