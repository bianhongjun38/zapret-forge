"""Transparent local RFC 7230 CRLF-prefix bridge for Cloudflare HTTP/WS/XHTTP edges.

Evolved from winws-dpi-shield's crlf_bridge.py with three key upgrades:
1. Dual pool schema compatibility: reads both zapret-forge `cf-pool.json` (`pool: [{ip, port}]`)
   and legacy winws-dpi-shield / `pool-asia.json` (`asia_ips` / `all_ips`).
2. Strict physical NIC binding (`local_addr=(src_ip, 0)`) so outbound connections never loop
   through Clash/Mihomo TUN virtual adapters.
3. 15s sticky POP affinity, 5-port rotation [8880, 2052, 2082, 2086, 2095], 30-min cooldown on
   consecutive errors, and zero-buffer TCP_NODELAY full-duplex asyncio relaying.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
import time
from pathlib import Path
from typing import Any

from .config import is_loopback_host
from .probes import detect_physical_source_ip

CF_PORTS = [8880, 2052, 2082, 2086, 2095]
CONNECT_TIMEOUT = 1.5
IDLE_TIMEOUT = 600.0
COOLDOWN_SECONDS = 1800.0
MAX_FAILS_BEFORE_COOLDOWN = 2
RELOAD_INTERVAL = 60.0
STICKY_SECONDS = 15.0
MAX_CONCURRENT_CLIENTS = 256
SRC_IP_TTL_SECONDS = 15.0


class _SourceIpCache:
    """Dynamically tracks active physical NIC IP so Wi-Fi <-> 5G switches never break binding."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._ip: str | None = None
        self._expires_at = 0.0

    def get(self) -> str | None:
        if not self.enabled:
            return None
        now = time.monotonic()
        if now >= self._expires_at:
            self._ip = detect_physical_source_ip()
            self._expires_at = now + SRC_IP_TTL_SECONDS
        return self._ip

    def invalidate(self) -> None:
        self._expires_at = 0.0


class PoolManager:
    """Hot-reloading Cloudflare edge pool with health cooldown & POP stickiness."""

    def __init__(self, pool_path: str | Path):
        self.pool_path = Path(pool_path)
        self.ips: list[str] = []
        self._last_check = 0.0
        self._last_mtime = 0.0
        self._fail_counts: dict[tuple[str, int], int] = {}
        self._cooldown_until: dict[tuple[str, int], float] = {}
        self._rr_port_idx = 0
        self._sticky_ep: tuple[str, int] | None = None
        self._sticky_until = 0.0
        self.reload(force=True)

    def reload(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_check) < RELOAD_INTERVAL:
            return
        self._last_check = now
        try:
            st = os.stat(self.pool_path)
            if not force and st.st_mtime == self._last_mtime:
                return
            data = json.loads(self.pool_path.read_text(encoding="utf-8-sig"))
            merged: list[str] = []
            seen: set[str] = set()

            # Format A: zapret-forge cf-pool.json (`pool: [{ip, ...}]`)
            for item in data.get("pool", []):
                if isinstance(item, dict):
                    ip = str(item.get("ip", "")).strip()
                    if ip and ip not in seen:
                        seen.add(ip)
                        merged.append(ip)
            # Format B: winws-dpi-shield / pool-asia.json (`asia_ips`, `all_ips`)
            for key in ("asia_ips", "all_ips"):
                for ip in data.get(key, []):
                    if isinstance(ip, str) and ip.strip() and ip.strip() not in seen:
                        seen.add(ip.strip())
                        merged.append(ip.strip())

            self.ips = merged
            self._last_mtime = st.st_mtime
        except (FileNotFoundError, OSError, ValueError):
            pass

    def pick_candidates(self, count: int = 4) -> list[tuple[str, int]]:
        self.reload()
        if not self.ips:
            return []

        now = time.monotonic()
        top_ips = self.ips[:8] if len(self.ips) > 8 else list(self.ips)
        rest_ips = self.ips[8:]

        healthy_top: list[tuple[str, int]] = []
        for ip in top_ips:
            ports = list(CF_PORTS)
            start_idx = self._rr_port_idx % len(ports)
            self._rr_port_idx += 1
            ordered_ports = ports[start_idx:] + ports[:start_idx]
            for port in ordered_ports:
                if self._cooldown_until.get((ip, port), 0.0) <= now:
                    healthy_top.append((ip, port))
                    break

        if not healthy_top:
            for ip in rest_ips:
                for port in CF_PORTS:
                    if self._cooldown_until.get((ip, port), 0.0) <= now:
                        healthy_top.append((ip, port))
                        break

        if not healthy_top:
            self._cooldown_until.clear()
            self._fail_counts.clear()
            healthy_top = [(ip, 8880) for ip in top_ips]

        if (
            self._sticky_ep is not None
            and now < self._sticky_until
            and self._cooldown_until.get(self._sticky_ep, 0.0) <= now
        ):
            others = [ep for ep in healthy_top if ep != self._sticky_ep]
            random.shuffle(others)
            return ([self._sticky_ep] + others)[:count]

        head = healthy_top[:6]
        tail = healthy_top[6:]
        random.shuffle(head)
        random.shuffle(tail)
        ordered = (head + tail)[:count]
        if ordered:
            self._sticky_ep = ordered[0]
            self._sticky_until = now + STICKY_SECONDS
        return ordered

    def mark_success(self, ip: str, port: int) -> None:
        self._fail_counts.pop((ip, port), None)
        self._cooldown_until.pop((ip, port), None)

    def mark_failure(self, ip: str, port: int) -> None:
        key = (ip, port)
        if self._sticky_ep == key:
            self._sticky_ep = None
            self._sticky_until = 0.0
        cnt = self._fail_counts.get(key, 0) + 1
        self._fail_counts[key] = cnt
        if cnt >= MAX_FAILS_BEFORE_COOLDOWN:
            self._cooldown_until[key] = time.monotonic() + COOLDOWN_SECONDS
            self._fail_counts[key] = 0


def _set_nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


async def _pipe_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    idle_timeout: float,
    on_first_data: Any = None,
) -> None:
    first = True
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), timeout=idle_timeout)
            if not data:
                break
            if first and on_first_data is not None:
                first = False
                on_first_data(data)
            writer.write(data)
            await writer.drain()
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            pass
    except Exception:
        pass


async def handle_client(
    local_reader: asyncio.StreamReader,
    local_writer: asyncio.StreamWriter,
    pool: PoolManager,
    *,
    src_ip: str | None = None,
    src_ip_cache: _SourceIpCache | None = None,
    semaphore: asyncio.Semaphore | None = None,
    verbose: bool = False,
) -> None:
    if semaphore is not None:
        await semaphore.acquire()
    _set_nodelay(local_writer)
    remote_reader: asyncio.StreamReader | None = None
    remote_writer: asyncio.StreamWriter | None = None
    chosen: tuple[str, int] | None = None

    try:
        try:
            first_chunk = await asyncio.wait_for(local_reader.read(65536), timeout=15.0)
        except Exception:
            return
        if not first_chunk:
            return

        payload = first_chunk if first_chunk.startswith(b"\r\n") else (b"\r\n" + first_chunk)
        candidates = pool.pick_candidates(count=4)
        if not candidates:
            if verbose:
                print(f"[crlf-bridge] empty IP pool ({pool.pool_path})", flush=True)
            return

        active_src = src_ip_cache.get() if src_ip_cache is not None else src_ip
        local_addr = (active_src, 0) if active_src else None
        last_err: Exception | None = None
        for ip, port in candidates:
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, local_addr=local_addr),
                    timeout=CONNECT_TIMEOUT,
                )
                chosen = (ip, port)
                break
            except OSError as exc:
                # If network interface IP changed, invalidate cache and retry once on fresh NIC
                if src_ip_cache is not None:
                    src_ip_cache.invalidate()
                    refreshed = src_ip_cache.get()
                    local_addr = (refreshed, 0) if refreshed else None
                last_err = exc
                pool.mark_failure(ip, port)
                remote_reader = None
                remote_writer = None
            except Exception as exc:
                last_err = exc
                pool.mark_failure(ip, port)
                remote_reader = None
                remote_writer = None

        if remote_writer is None or remote_reader is None or chosen is None:
            if verbose:
                print(f"[crlf-bridge] all candidates failed: {last_err}", flush=True)
            return

        _set_nodelay(remote_writer)
        remote_writer.write(payload)
        await remote_writer.drain()

        ip, port = chosen
        got_down = {"ok": False}
        start_ts = time.monotonic()

        def on_down(first_bytes: bytes) -> None:
            if not got_down["ok"]:
                got_down["ok"] = True
                head = first_bytes[:32]
                if head.startswith((b"HTTP/1.1 5", b"HTTP/1.1 400", b"HTTP/1.1 403", b"HTTP/1.1 301")):
                    pool.mark_failure(ip, port)
                else:
                    pool.mark_success(ip, port)

        up_task = asyncio.create_task(_pipe_stream(local_reader, remote_writer, IDLE_TIMEOUT))
        down_task = asyncio.create_task(
            _pipe_stream(remote_reader, local_writer, IDLE_TIMEOUT, on_first_data=on_down)
        )
        await asyncio.gather(up_task, down_task)

        if not got_down["ok"] and (time.monotonic() - start_ts) < 5.0:
            pool.mark_failure(ip, port)
    finally:
        for w in (remote_writer, local_writer):
            if w is not None:
                try:
                    w.close()
                    await asyncio.wait_for(w.wait_closed(), timeout=1.0)
                except Exception:
                    pass
        if semaphore is not None:
            semaphore.release()


async def run_bridge_server(
    host: str,
    port: int,
    pool_path: str | Path,
    *,
    bind_physical: bool = True,
    verbose: bool = False,
) -> None:
    if not is_loopback_host(host):
        raise ValueError(f"Refusing to bind crlf-bridge to non-loopback host: {host!r}")
    pool = PoolManager(pool_path)
    src_cache = _SourceIpCache(enabled=bind_physical)
    sem = asyncio.Semaphore(MAX_CONCURRENT_CLIENTS)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, pool, src_ip_cache=src_cache, semaphore=sem, verbose=verbose),
        host,
        port,
        backlog=256,
    )
    print(
        f"[zapret-forge] crlf-bridge listening on {host}:{port} (pool={len(pool.ips)} IPs, bind_physical={bind_physical})",
        flush=True,
    )
    async with server:
        await server.serve_forever()


async def _selftest_async(host: str, port: int, pool_path: str | Path) -> dict[str, Any]:
    pool = PoolManager(pool_path)
    if not pool.ips:
        return {"ok": False, "skipped": True, "error": f"Empty CF IP pool at {pool_path}"}

    src_ip = detect_physical_source_ip()
    ephemeral_server = None
    target_port = port

    probe_sock = socket.socket()
    probe_sock.settimeout(0.35)
    already_up = probe_sock.connect_ex((host, port)) == 0
    probe_sock.close()

    if not already_up:
        ephemeral_server = await asyncio.start_server(
            lambda r, w: handle_client(r, w, pool, src_ip=src_ip, verbose=False),
            host,
            0,
        )
        target_port = ephemeral_server.sockets[0].getsockname()[1]

    try:
        t0 = time.perf_counter()
        rd, wr = await asyncio.wait_for(asyncio.open_connection(host, target_port), timeout=3.0)
        wr.write(
            b"GET /cdn-cgi/trace HTTP/1.1\r\n"
            b"Host: www.cloudflare.com\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"Connection: close\r\n\r\n"
        )
        await wr.drain()
        resp = b""
        while len(resp) < 4096:
            chunk = await asyncio.wait_for(rd.read(2048), timeout=5.0)
            if not chunk:
                break
            resp += chunk
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        wr.close()
        txt = resp.decode("latin1", "replace")
        if "200 OK" in txt and "colo=" in txt:
            colo = next((line.split("=", 1)[1].strip() for line in txt.splitlines() if line.startswith("colo=")), "")
            ray = next((line.split(":", 1)[1].strip() for line in txt.splitlines() if line.lower().startswith("cf-ray:")), "")
            return {
                "ok": True,
                "rtt_ms": rtt_ms,
                "port": target_port,
                "reused_daemon": already_up,
                "physical_source_ip": src_ip,
                "pool_size": len(pool.ips),
                "colo": colo,
                "cf_ray": ray,
            }
        return {"ok": False, "rtt_ms": rtt_ms, "error": f"Unexpected HTTP reply: {txt[:160]}"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if ephemeral_server is not None:
            ephemeral_server.close()
            await ephemeral_server.wait_closed()


def run_bridge_selftest(host: str, port: int, pool_path: str | Path) -> dict[str, Any]:
    """Synchronous entrypoint for CLI, selfcheck, and Web Console API."""
    return asyncio.run(_selftest_async(host, port, pool_path))
