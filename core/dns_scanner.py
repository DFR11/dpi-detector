from __future__ import annotations

import os
import struct
import asyncio
import base64
import time
import ssl
import logging
from typing import Optional
logger = logging.getLogger(__name__)
import httpx
from utils import config
from cli.console import console
from utils.network import pin_host, get_resolved_ip, is_ip_literal
from utils.error_classifier import classify_connect_error, classify_read_error

# ── 已知解析器白名单 ────────────────────────────────────────
# 若发往某服务器的 UDP 查询实际由该名单中的解析器处理
# （出口 IP 的 /24 与已知公共 DNS 的网段一致）——这是篡改到
# 已知解析器，而非 TSPU 劫持：显示绿色而非红色。
# MSK-IX/NSDI 不纳入——属俄罗斯本土服务，单独按 _is_domestic 判断。


# 按名称的服务器白名单（子串匹配，不区分大小写）：若所声明的
# DNS 服务器名为例如 "Google"，其出口不视为劫持。
# 该名单已移至 config.yml（DNS_KNOWN_RESOLVER_NAMES）。
from core.dns import (
    _SingleQueryProto,
    _Socks5UdpRelay,
    _build_dns_query,
    _dns_name_sort_key,
    _doh_exc_status,
    _doh_url_with_port,
    _known_resolver,
    _load_asn_cache,
    _lookup_asn_name,
    _parse_dns_response,
    _parse_socks_proxy,
    _parse_txt_response,
    _probe_udp_all,
    _resolve_udp_native,
    _save_asn_cache,
    _skip_dns_name,
    _split_dot_endpoint,
    create_dot_ssl_context,
    _unwrap_socks_udp,
    collect_stub_ips_silently,
    probe_resolver_ip,
    resolve_asn_names,
)
from core.dns.render import render_dns_availability_results

__all__ = [
    "_SingleQueryProto",
    "_Socks5UdpRelay",
    "_build_dns_query",
    "_dns_name_sort_key",
    "_doh_exc_status",
    "_doh_url_with_port",
    "_known_resolver",
    "_load_asn_cache",
    "_lookup_asn_name",
    "_parse_dns_response",
    "_parse_socks_proxy",
    "_parse_txt_response",
    "_probe_udp_all",
    "_resolve_udp_native",
    "_save_asn_cache",
    "_skip_dns_name",
    "_split_dot_endpoint",
    "_unwrap_socks_udp",
    "check_dns_availability",
    "collect_stub_ips_silently",
    "probe_resolver_ip",
    "resolve_asn_names",
]

async def check_dns_availability() -> dict:
    """
    测试 1：DNS 服务器可用性 + ping + 篡改检测。

    两阶段方案（使 ping 与篡改检测互不干扰）：
      阶段 A（UDP）：可信域名（未受审查）——用其测量 ping
                    并判断服务器是否存活。
      阶段 B（UDP）：若服务器存活——向同一批服务器查询
                    被封域名；将 UDP 响应与 DoH 真值对比
                    可发现篡改。对被封域名"无响应"同样
                    视为篡改（无响应的封锁），而非不可用。

    DoH（Wire）直接检测被封域名——这是"真值"基准，
    UDP 响应与之对比。每台服务器一条 TLS 连接，查询
    顺序发送（规避 TSPU 固定的 300ms 延迟）。

    表格：运营商 | DoH 最小 | UDP 最小 | 实际 UDP 解析器 | 篡改
    """
    servers = getattr(config, "DNS_AVAILABILITY_SERVERS", [])
    # 可信域名（未受审查）——用其测 ping 与可用性
    allowed = getattr(config, "DNS_AVAILABILITY_DOMAINS", ["vk.ru", "gosuslugi.ru"])
    # 被封域名（来自测试 1）——用其发现篡改
    forbidden = getattr(config, "DNS_CHECK_DOMAINS", [])
    timeout = getattr(config, "DNS_AVAILABILITY_TIMEOUT", config.DNS_CHECK_TIMEOUT)

    if not servers:
        console.print("[yellow]config.yml 中未设置 DNS_AVAILABILITY_SERVERS——跳过本测试。[/yellow]")
        return {"doh_ok": 0, "doh_total": 0, "dot_ok": 0, "dot_total": 0,
                "udp_ok": 0, "udp_total": 0,
                "hijacked_brands": [], "resolvers_total": 0}

    proxy_url = getattr(config, "PROXY_URL", None)
    socks_proxy = _parse_socks_proxy(proxy_url) if proxy_url else None

    # ── 对服务器分组 ────────────────────────────────────────────────────
    # 记录格式：[地址, 名称, 类型, 端口?]——第 4 个元素可选
    # （默认值：UDP 53、DoH 443、DoT 853）——用于非标准端口。
    def _entry_port(s: list, default: int) -> int:
        try:
            return int(s[3]) if len(s) > 3 else default
        except (TypeError, ValueError):
            return default

    udp_servers  = [(s[0], s[1], _entry_port(s, 53)) for s in servers if s[2] == "udp"]
    wire_servers = [(s[0], s[1], _entry_port(s, 443)) for s in servers if s[2] == "doh_wire"]
    doh_servers  = wire_servers  # 仅 Wire
    dot_servers  = [(s[0], s[1], _entry_port(s, 853)) for s in servers if s[2] == "dot"]



    # ── 按出现顺序去重的运营商名称 ─────────────────────
    all_names: list[str] = []
    seen: set[str] = set()
    for _, n, _ in (doh_servers + udp_servers + dot_servers):
        if n not in seen:
            all_names.append(n)
            seen.add(n)
    # 手工排序：热门（google/cf/quad9/adguard）→ 其余按
    # 字母顺序 → 俄罗斯的排在最后（xbox/comss/yandex/geohide/msk-ix/nsdi）
    all_names.sort(key=_dns_name_sort_key)

    doh_by_name: dict[str, list[str]] = {}
    udp_by_name: dict[str, list[str]] = {}
    dot_by_name: dict[str, list[str]] = {}
    doh_ports: dict[str, list[int]] = {}
    udp_ports: dict[str, list[int]] = {}
    dot_ports: dict[str, list[int]] = {}
    for a, n, p in doh_servers:
        doh_by_name.setdefault(n, []).append(a)
        doh_ports.setdefault(n, []).append(p)
    for a, n, p in udp_servers:
        udp_by_name.setdefault(n, []).append(a)
        udp_ports.setdefault(n, []).append(p)
    for a, n, p in dot_servers:
        dot_by_name.setdefault(n, []).append(a)
        dot_ports.setdefault(n, []).append(p)

    # ── 标题 ─────────────────────────────────────────────────────────────
    console.print(
        f"\n[bold]检测 DNS 服务器可用性[/bold]  "
        f"[dim]DoH: {len(doh_servers)} | DoT: {len(dot_servers)} | UDP: {len(udp_servers)}"
        f" | 被封域名：{len(forbidden)} | 可信域名：{len(allowed)}"
        f" | timeout: {timeout}s[/dim]"
    )
    console.print()

    # ── 端点表格（DoH、DoT、UDP） ───────────────────────────────────
    from rich.table import Table as _Table

    if doh_servers:
        doh_table = _Table(title="[bold magenta]DoH 端点[/bold magenta]",
                           show_header=True, header_style="bold magenta",
                           border_style="dim", box=None, pad_edge=False)
        doh_table.add_column("运营商", style="bold cyan", no_wrap=True, min_width=16)
        doh_table.add_column("DoH URL", style="dim", no_wrap=False)
        for name in all_names:
            urls = doh_by_name.get(name, [])
            if not urls:
                continue
            dports = doh_ports.get(name, [])
            doh_disp = [_doh_url_with_port(u, p) if p != 443 else u
                        for u, p in zip(urls, dports)]
            doh_str = "\n".join(f"{u} [dim]#{i+1}[/dim]" if len(doh_disp) > 1 else u
                                for i, u in enumerate(doh_disp))
            doh_table.add_row(name, doh_str)
        console.print(doh_table)
        console.print()

    if dot_servers:
        dot_table = _Table(title="[bold magenta]DoT 端点[/bold magenta]",
                           show_header=True, header_style="bold magenta",
                           border_style="dim", box=None, pad_edge=False)
        dot_table.add_column("运营商", style="bold cyan", no_wrap=True, min_width=16)
        dot_table.add_column("DoT 端点", style="dim", no_wrap=False)
        for name in all_names:
            eps = dot_by_name.get(name, [])
            if not eps:
                continue
            eports = dot_ports.get(name, [])
            dot_disp = [f"{e}:{p}" if p != 853 else e
                        for e, p in zip(eps, eports)]
            dot_str = ", ".join(f"{e} [dim]#{i+1}[/dim]" if len(dot_disp) > 1 else e
                                for i, e in enumerate(dot_disp))
            dot_table.add_row(name, dot_str)
        console.print(dot_table)
        console.print()

    if udp_servers:
        udp_table = _Table(title="[bold magenta]UDP 端点[/bold magenta]",
                           show_header=True, header_style="bold magenta",
                           border_style="dim", box=None, pad_edge=False)
        udp_table.add_column("运营商", style="bold cyan", no_wrap=True, min_width=16)
        udp_table.add_column("UDP 端点", style="dim", no_wrap=False)
        for name in all_names:
            ips = udp_by_name.get(name, [])
            if not ips:
                continue
            uports = udp_ports.get(name, [])
            udp_disp = [f"{ip}:{p}" if p != 53 else ip
                        for ip, p in zip(ips, uports)]
            udp_str = ", ".join(f"{ip} [dim]#{i+1}[/dim]" if len(udp_disp) > 1 else ip
                                for i, ip in enumerate(udp_disp))
            udp_table.add_row(name, udp_str)
        console.print(udp_table)
        console.print()

    # ── 检测域名与声明 ──────────────────────────────────────────
    console.print(
        f"[bold]用于检测的被封域名：[/bold] {', '.join(forbidden)}\n"
        f"[bold]用于检测的未被封域名：[/bold] {', '.join(allowed)}\n"
        "[bold yellow]注意：[/bold yellow] 这是独立检测，不使用您已配置的 DNS！"
    )
    if proxy_url and not socks_proxy:
        console.print(
            "[yellow]代理不是 SOCKS5——UDP 探测将直连："
            "无法经 HTTP 代理中继 UDP。[/yellow]"
        )

    # ── 进度计数器 ─────────────────────────────────────────────────────
    total_probes  = len(doh_servers) + len(udp_servers) + len(dot_servers)
    done_count    = 0
    progress_lock = asyncio.Lock()

    def _redraw_progress():
        import sys
        bar = f"  正在检测服务器... {done_count}/{total_probes}"
        sys.stderr.write(f"\r{bar}   ")
        sys.stderr.flush()

    async def _tick():
        nonlocal done_count
        async with progress_lock:
            done_count += 1
            _redraw_progress()

    # ── 测量数据 ────────────────────────────────────────────────────────
    # raw[(kind, addr, name)][domain] = elapsed_ms or None（耗时/是否成功）
    raw: dict[tuple, dict[str, Optional[int]]] = {}
    fail_reasons: dict[tuple, str] = {}   # (kind, addr, name) -> 失败原因标签
    # 各域名响应：(kind, addr, name, domain) -> list[ip] | "NXDOMAIN" |
    # "PARSE_ERR" | None（超时/无响应）。用于篡改对比。
    udp_answers: dict[tuple, object] = {}
    doh_answers: dict[tuple, object] = {}
    dot_answers: dict[tuple, object] = {}

    # ── UDP 探测：阶段 A（可信）→ 阶段 B（被封，若存活） ──────
    async def _probe_udp(addr: str, name: str, port: int = 53) -> None:
        key = ("udp", addr, name)
        loop = asyncio.get_running_loop()
        udp_sem = asyncio.Semaphore(getattr(config, "DNS_UDP_CONCURRENCY", 15))

        async def _wait(domain: str):
            async with udp_sem:
                if socks_proxy:
                    elapsed_ms, parsed = await _Socks5UdpRelay(*socks_proxy).query(
                        addr, domain, timeout, port
                    )
                    ok = isinstance(parsed, list)   # "成功"——仅当有真实 IP
                    return domain, (elapsed_ms if ok else None), parsed
                q = _build_dns_query(domain)
                tx_id = q[:2]
                fut = loop.create_future()
                transport = None
                t0 = time.perf_counter()
                try:
                    transport, _ = await loop.create_datagram_endpoint(
                        lambda: _SingleQueryProto(fut), remote_addr=(addr, port)
                    )
                    transport.sendto(q)
                    data, t_recv = await asyncio.wait_for(fut, timeout=timeout)
                    elapsed_ms = round((t_recv - t0) * 1000, 1)
                    parsed = _parse_dns_response(data, tx_id)
                    ok = isinstance(parsed, list)   # "成功"——仅当有真实 IP
                    return domain, (elapsed_ms if ok else None), parsed
                except Exception as e:
                    logger.debug("UDP probe error for %s: %s", domain, e, exc_info=True)
                    return domain, None, None
                finally:
                    if transport:
                        transport.close()

        # 阶段 A：用可信域名测可用性
        pairs_a = await asyncio.gather(*[_wait(d) for d in allowed])
        available = any(e is not None for _, e, _ in pairs_a)
        res = {d: e for d, e, _ in pairs_a}
        for d, _e, parsed in pairs_a:
            udp_answers[("udp", addr, name, d)] = parsed
        # 阶段 B：仅对存活服务器——用被封域名检测篡改
        if available and forbidden:
            pairs_b = await asyncio.gather(*[_wait(d) for d in forbidden])
            res.update((d, e) for d, e, _ in pairs_b)
            for d, _e, parsed in pairs_b:
                udp_answers[("udp", addr, name, d)] = parsed
        raw[key] = res
        await _tick()

    # ── DoH JSON 探测（未被调用，保留以兼容） ───────────
    async def _probe_doh_json(addr: str, name: str) -> None:
        key = ("doh_json", addr, name)
        cli_timeout = httpx.Timeout(timeout, connect=timeout, pool=2.0)
        doh_sem = asyncio.Semaphore(getattr(config, "DNS_DOH_CONCURRENCY", 20))

        async def _one(domain: str, client: httpx.AsyncClient):
            async with doh_sem:
                t0 = time.perf_counter()
                try:
                    resp = await client.get(addr, params={"name": domain, "type": "A"})
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                    if resp.status_code != 200:
                        return domain, None, None
                    data = resp.json()
                    if data.get("Status") == 3:
                        return domain, None, "NXDOMAIN"
                    ips = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
                    return domain, (elapsed_ms if ips else None), (ips if ips else None)
                except Exception as e:
                    logger.debug("DoH JSON probe error for %s: %s", domain, e, exc_info=True)
                    return domain, None, None

        try:
            async with httpx.AsyncClient(
                timeout=cli_timeout,
                headers={"Accept": "application/dns-json", "User-Agent": config.USER_AGENT},
                proxy=proxy_url, trust_env=False,
            ) as client:
                try:
                    warmup_q = forbidden[0] if forbidden else "google.com"
                    await client.get(addr, params={"name": warmup_q, "type": "A"})
                except Exception as e:
                    logger.debug("DoH JSON warmup error: %s", e)
                pairs = await asyncio.gather(*[_one(d, client) for d in forbidden])
        except Exception as e:
            logger.debug("DoH JSON client error: %s", e, exc_info=True)
            pairs = [(d, None, None) for d in forbidden]
        raw[key] = {d: e for d, e, _ in pairs}
        for d, _e, parsed in pairs:
            doh_answers[("doh_json", addr, name, d)] = parsed
        await _tick()

    # ── DoH Wire 探测：被封域名的"真值"基准 ───────────────
    # 每台服务器一个客户端、一条 TLS 连接，正式查询顺序发送
    # （否则每个查询都新建连接，付出 TSPU 的 +300ms 代价）。
    async def _probe_doh_wire(addr: str, name: str, port: int = 443) -> None:
        key = ("doh_wire", addr, name)
        orig_addr = addr   # 绑定前的地址——按它保存响应（与 doh_by_name 一致）
        try:
            # 非标准端口——在绑定前插入 URL
            if port != 443:
                addr = _doh_url_with_port(addr, port)
            # 绑定所选地址族的 IP：按 A/AAAA 记录连接，
            # SNI 与 Host 取自服务器名称
            addr, ehost = await pin_host(addr)
        except Exception as err:
            logger.debug("DoH pin_host error for %s: %s", addr, err)
            fail_reasons.setdefault(key, "[yellow]DNS FAIL[/yellow]")
            raw[key] = dict.fromkeys(forbidden)
            for d in forbidden:
                doh_answers[("doh_wire", orig_addr, name, d)] = None
            await _tick()
            return

        ehost_headers = {"Host": ehost} if ehost else {}
        ehost_ext = {"sni_hostname": ehost} if ehost else None
        cli_timeout = httpx.Timeout(timeout, connect=timeout, pool=2.0)
        doh_sem = asyncio.Semaphore(getattr(config, "DNS_DOH_CONCURRENCY", 20))
        single_conn = httpx.Limits(max_connections=1, max_keepalive_connections=1)
        async def _do_probe() -> list:
            conn_state = {"stage": "init"}

            async def _trace_hook(event_name: str, info):
                if event_name == "connection.connect_tcp.started":
                    conn_state["stage"] = "tcp_connect"
                elif event_name == "connection.connect_tcp.complete":
                    conn_state["stage"] = "tcp_connected"
                elif event_name == "connection.start_tls.started":
                    conn_state["stage"] = "tls_handshake"
                elif event_name == "connection.start_tls.complete":
                    conn_state["stage"] = "tls_connected"

            trace_ext = {**ehost_ext, "trace": _trace_hook} if ehost_ext else {"trace": _trace_hook}

            async def _one(domain: str, client: httpx.AsyncClient):
                async with doh_sem:
                    query = _build_dns_query(domain)
                    tx_id = query[:2]
                    last_err: Optional[Exception] = None
                    for attempt in range(2):
                        if attempt:
                            await asyncio.sleep(0.3 + os.urandom(1)[0] / 255 * 0.7)
                        try:
                            t0 = time.perf_counter()
                            resp = await client.post(
                                addr, content=query,
                                headers={
                                    "Content-Type": "application/dns-message",
                                    "Accept":       "application/dns-message",
                                    "User-Agent":   config.USER_AGENT,
                                    **ehost_headers,
                                },
                                extensions=trace_ext,
                            )
                            if resp.status_code != 200:
                                dns_b64 = base64.urlsafe_b64encode(query).rstrip(b'=').decode()
                                t0 = time.perf_counter()
                                resp = await client.get(
                                    addr, params={"dns": dns_b64},
                                    headers={"Accept": "application/dns-message",
                                             "User-Agent": config.USER_AGENT,
                                             **ehost_headers},
                                    extensions=trace_ext,
                                )
                            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                            if resp.status_code != 200:
                                return domain, None, None
                            result = _parse_dns_response(resp.content, tx_id)
                            ok = isinstance(result, list)
                            return domain, (elapsed_ms if ok else None), result
                        except Exception as err:
                            last_err = err
                    if last_err is not None:
                        _record_fail(last_err)
                    return domain, None, None

            try:
                async with httpx.AsyncClient(
                    timeout=cli_timeout,
                    proxy=proxy_url, trust_env=False, http2=True,
                    limits=single_conn,
                ) as client:

                    def _record_fail(err: Exception) -> None:
                        if key in fail_reasons:
                            return
                        stage = conn_state.get("stage", "init")
                        if isinstance(err, (httpx.ReadTimeout, httpx.ReadError,
                                            httpx.RemoteProtocolError, httpx.WriteTimeout,
                                            httpx.PoolTimeout)):
                            label, _, _ = classify_read_error(err, 0, stage=stage)
                        else:
                            label, _, _ = classify_connect_error(err, 0, stage=stage)
                        fail_reasons[key] = label

                    try:
                        warmup = _build_dns_query(forbidden[0] if forbidden else "google.com")
                        await client.post(
                            addr, content=warmup,
                            headers={"Content-Type": "application/dns-message",
                                     "Accept": "application/dns-message",
                                     "User-Agent": config.USER_AGENT,
                                     **ehost_headers},
                            extensions=trace_ext,
                        )
                    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.TimeoutException) as err:
                        _record_fail(err)
                        return [(d, None, None) for d in forbidden]
                    except Exception as e:
                        logger.debug("DoH wire warmup non-critical error: %s", e)

                    # 正式查询顺序发送（规避 TSPU 固定的 300ms 延迟）
                    results = []
                    for d in forbidden:
                        results.append(await _one(d, client))
                    return results
            except Exception as err:
                if isinstance(err, (TimeoutError, asyncio.TimeoutError)):
                    fail_reasons.setdefault(key, "[red]TIMEOUT[/red]")
                else:
                    fail_reasons.setdefault(
                        key, f"[red]UNKNOWN[/red] [dim]{type(err).__name__}[/dim]"
                    )
                return [(d, None, None) for d in forbidden]

        try:
            pairs = await asyncio.wait_for(_do_probe(), timeout=timeout * 2 + 3.0)
            raw[key] = {d: e for d, e, _ in pairs}
            for d, _e, parsed in pairs:
                doh_answers[("doh_wire", orig_addr, name, d)] = parsed
        except (asyncio.TimeoutError, Exception):
            fail_reasons.setdefault(key, "[red]TIMEOUT[/red]")
            raw[key] = dict.fromkeys(forbidden)
            for d in forbidden:
                doh_answers[("doh_wire", orig_addr, name, d)] = None
        finally:
            await _tick()

    # ── DoT 探测（RFC 7858）：TLS:853，带 2 字节 length-prefix 的 wire 查询 ───
    # 每台服务器一条 TLS 连接，查询顺序发送（同 DoH Wire）。
    # httpx 不支持 DoT——使用原生 asyncio。不支持代理（同 UDP）。

    async def _probe_dot(addr: str, name: str, port: int = 853) -> None:
        key = ("dot", addr, name)
        try:
            host, ep_port = _split_dot_endpoint(addr)
            # 配置的第 4 个元素覆盖端口；否则用地址中的端口（'host:port'）
            if port == 853:
                port = ep_port
            # 按所选地址族的 IP 连接（config.IP_VERSION），
            # SNI/证书按服务器名称（IP 字面量则用 IP-SAN）
            if is_ip_literal(host):
                connect_host = server_hostname = host
            else:
                ip = await get_resolved_ip(host)
                connect_host, server_hostname = (ip or host), host
        except Exception as err:
            logger.debug("DoT resolve error for %s: %s", addr, err)
            fail_reasons.setdefault(key, "[yellow]DNS FAIL[/yellow]")
            raw[key] = dict.fromkeys(forbidden)
            for d in forbidden:
                dot_answers[("dot", addr, name, d)] = None
            await _tick()
            return
        ctx = create_dot_ssl_context()
        conn_state = {"stage": "init"}

        def _record_fail(err: Exception) -> None:
            if key in fail_reasons:
                return
            stage = conn_state.get("stage", "init")
            label, _, _ = classify_connect_error(err, 0, stage=stage)
            fail_reasons[key] = label
        async def _one(domain: str, reader, writer) -> tuple:
            q = _build_dns_query(domain)
            tx_id = q[:2]
            try:
                t0 = time.perf_counter()
                writer.write(struct.pack("!H", len(q)) + q)
                await writer.drain()
                (n,) = struct.unpack("!H", await asyncio.wait_for(
                    reader.readexactly(2), timeout=timeout))
                data = await asyncio.wait_for(reader.readexactly(n), timeout=timeout)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                parsed = _parse_dns_response(data, tx_id)
                ok = isinstance(parsed, list)
                return domain, (elapsed_ms if ok else None), parsed
            except Exception as e:
                logger.debug("DoT query error for %s: %s", domain, e, exc_info=True)
                return domain, None, None

        async def _do_probe() -> list:
            try:
                conn_state["stage"] = "tcp_connect"
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(connect_host, port, ssl=ctx,
                                            server_hostname=server_hostname),
                    timeout=timeout,
                )
                conn_state["stage"] = "tls_connected"
            except Exception as err:
                if isinstance(err, ssl.SSLError):
                    conn_state["stage"] = "tls_handshake"
                _record_fail(err)
                return [(d, None, None) for d in forbidden]
            try:
                # warmup：确认服务器确实经 TLS 响应
                q = _build_dns_query(forbidden[0] if forbidden else "google.com")
                writer.write(struct.pack("!H", len(q)) + q)
                await writer.drain()
                (n,) = struct.unpack("!H", await asyncio.wait_for(
                    reader.readexactly(2), timeout=timeout))
                await asyncio.wait_for(reader.readexactly(n), timeout=timeout)
                # 正式查询顺序发送（单流，同 DoH Wire）
                results = []
                for d in forbidden:
                    results.append(await _one(d, reader, writer))
                return results
            except Exception as err:
                _record_fail(err)
                return [(d, None, None) for d in forbidden]
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception as e:
                    logger.debug("DoT writer close error: %s", e)

        try:
            pairs = await asyncio.wait_for(_do_probe(), timeout=timeout * 2 + 3.0)
            raw[key] = {d: e for d, e, _ in pairs}
            for d, _e, parsed in pairs:
                dot_answers[("dot", addr, name, d)] = parsed
        except (asyncio.TimeoutError, Exception):
            fail_reasons.setdefault(key, "[red]TIMEOUT[/red]")
            raw[key] = dict.fromkeys(forbidden)
            for d in forbidden:
                dot_answers[("dot", addr, name, d)] = None
        finally:
            await _tick()

    # ── 启动：Wire + DoT + UDP ──────────────────────────────────────────
    probe_gate = asyncio.Semaphore(getattr(config, "DNS_PROBE_CONCURRENCY", 20))
    # ── 出口解析器：A whoami.akamai.net ────────────────────────────────
    egress: dict[tuple, Optional[str]] = {}

    async def _probe_egress(addr: str, name: str, port: int = 53) -> None:
        key = ("egress", addr, name)
        if socks_proxy:
            _elapsed, parsed = await _Socks5UdpRelay(*socks_proxy).query(
                addr, "whoami.akamai.net", timeout, port
            )
            egress[key] = parsed[0] if isinstance(parsed, list) and parsed else None
            return
        loop = asyncio.get_running_loop()
        result = None
        # 响应为空时重试：单次 whoami 探测
        # 可能丢失（超时/空响应）——重试一次可消除「出口未知」
        for attempt in range(2):
            fut: asyncio.Future = loop.create_future()
            transport = None
            try:
                q = _build_dns_query("whoami.akamai.net")
                transport, _ = await loop.create_datagram_endpoint(
                    lambda fut=fut: _SingleQueryProto(fut), remote_addr=(addr, port)
                )
                transport.sendto(q)
                data, _t = await asyncio.wait_for(fut, timeout=timeout)
                parsed = _parse_dns_response(data, q[:2])
                result = parsed[0] if isinstance(parsed, list) and parsed else None
            except Exception as e:
                logger.debug("probe_egress error for %s: %s", addr, e, exc_info=True)
                result = None
            finally:
                if transport:
                    transport.close()
            if result:
                break
            if attempt == 0:
                await asyncio.sleep(0.2)   # 避免落入同一超时时隙
        egress[key] = result

    async def _probe_udp_gated(addr, name, port):
        async with probe_gate:
            await _probe_udp(addr, name, port)

    async def _probe_doh_wire_gated(addr, name, port):
        async with probe_gate:
            await _probe_doh_wire(addr, name, port)
    async def _probe_dot_gated(addr, name, port):
        async with probe_gate:
            await _probe_dot(addr, name, port)

    egress_sem = asyncio.Semaphore(getattr(config, "DNS_EGRESS_CONCURRENCY", 10))

    async def _probe_egress_gated(addr, name, port):
        async with egress_sem:
            await _probe_egress(addr, name, port)

    # ── 出口 IP 的组织名称（经 DoH 查询 Team Cymru，RFC 8484） ────────
    # 端点在 config 中（CYMRU_DOH_SERVERS）：dns.google → cloudflare → yandex。
    _CYMRU_DOH = tuple(getattr(config, "CYMRU_DOH_SERVERS",
                               ("https://dns.google/dns-query",
                                "https://cloudflare-dns.com/dns-query",
                                "https://common.dot.dns.yandex.net/dns-query")))

    async def _resolve_asn_names() -> dict[str, str]:
        return await resolve_asn_names(list(egress.values()), proxy_url=getattr(config, "PROXY_URL", None))

    _redraw_progress()
    if udp_servers:
        await asyncio.gather(
            *[_probe_udp_gated(a, n, p) for a, n, p in udp_servers]
          + [_probe_egress_gated(a, n, p) for a, n, p in udp_servers],
            return_exceptions=True
        )
    # 在后台解析 egress 组织名称——与 DoH/DoT 探测并行，
    # 避免在结束时等待（此前会在测试后多等数秒）
    org_task = asyncio.create_task(_resolve_asn_names()) if udp_servers else None

    if wire_servers:
        await asyncio.gather(*[_probe_doh_wire_gated(a, n, p) for a, n, p in wire_servers], return_exceptions=True)
    if dot_servers:
        await asyncio.gather(*[_probe_dot_gated(a, n, p) for a, n, p in dot_servers], return_exceptions=True)

    import sys
    sys.stderr.write(f"\r  已检测服务器：{done_count}/{total_probes}          \n")
    sys.stderr.flush()

    org_names = await org_task if org_task is not None else {}

    return render_dns_availability_results(
        allowed=allowed,
        forbidden=forbidden,
        raw=raw,
        fail_reasons=fail_reasons,
        doh_answers=doh_answers,
        udp_answers=udp_answers,
        dot_answers=dot_answers,
        egress=egress,
        org_names=org_names,
        all_names=all_names,
        doh_servers=doh_servers,
        udp_servers=udp_servers,
        dot_servers=dot_servers,
        doh_by_name=doh_by_name,
        udp_by_name=udp_by_name,
        dot_by_name=dot_by_name,
    )
