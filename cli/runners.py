import re
import time
import asyncio
import socket
import logging

logger = logging.getLogger(__name__)
import httpx
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from utils import config
from cli.console import console
from cli.ui import clean_hostname, build_domain_row
from core.tls_scanner import check_domain_tls, check_http_injection, create_dpi_client
from core.tcp16_scanner import check_tcp_16_20, check_tcp_16_20_with_rtt, probe_tcp_16_20
from utils.network import get_resolved_ip, get_fake_ip_type
from utils.error_classifier import ProbeStatus


# ── 工作协程 ──────────────────────────────────────────────────────────────────

async def _resolve_worker(domain_raw: str, semaphore: asyncio.Semaphore, stub_ips: set) -> dict:
    """
    阶段 0：DNS 解析（地址族取自 config.IP_VERSION）。
    dns_fake：False = 正常，True = 拦截页，None = DNS FAIL。

    关于 stub_ips 的说明：stub_ips 通过向公共服务器发送直连 UDP 查询收集。
    如果运营商只篡改系统解析器（操作系统层面的 DoH/DoT），
    而直连 UDP 是真实的——stub_ips 将为空，此处检测不到篡改。
    完整情况请看 DNS 测试（测试 1）的结果。
    """
    domain = clean_hostname(domain_raw)

    async with semaphore:
        resolved_ipv4 = await get_resolved_ip(domain)
        # IPv6 模式：失败时尝试 IPv4——区分 NXDOMAIN
        # 与「域名存在，但不支持 IPv6/IPv6 已禁用」
        v4_fallback = (
            await get_resolved_ip(domain, family=socket.AF_INET)
            if resolved_ipv4 is None and config.IP_VERSION == "ipv6"
            else None
        )

    entry = {
        "domain":       domain,
        "resolved_ipv4": resolved_ipv4,
        "dns_fake":     False,
        "t13v4_res":    ("[dim]—[/dim]", "", 0.0),
        "t12_res":      ("[dim]—[/dim]", "", 0.0),
        "http_res":     ("[dim]—[/dim]", ""),
    }

    if resolved_ipv4 is None:
        fail_detail = "域名未找到"
        if v4_fallback:
            fail_detail = "不支持 IPv6/已禁用"
        fail = "[yellow]DNS FAIL[/yellow]"
        entry["t13v4_res"] = (fail, fail_detail, 0.0)
        entry["t12_res"]   = (fail, fail_detail, 0.0)
        entry["http_res"]  = (fail, fail_detail)
        entry["dns_fake"]  = None
        return entry

    fake_type = get_fake_ip_type(resolved_ipv4)
    if fake_type != "fakeip" and stub_ips and resolved_ipv4 in stub_ips:
        fake_type = "isp"

    if fake_type == "isp":
        fake = "[bold red]DNS FAKE[/bold red]"
        detail = f"运营商拦截页 -> {resolved_ipv4}"
        entry["t13v4_res"] = (fake, detail, 0.0)
        entry["t12_res"]   = (fake, detail, 0.0)
        entry["http_res"]  = (fake, detail)
        entry["dns_fake"]  = True
    elif fake_type == "local":
        fake = "[bold yellow]LOCAL IP[/bold yellow]"
        detail = f"本地 IP -> {resolved_ipv4}"
        entry["t13v4_res"] = (fake, detail, 0.0)
        entry["t12_res"]   = (fake, detail, 0.0)
        entry["http_res"]  = (fake, detail)
        entry["dns_fake"]  = True

    return entry

async def _tls_worker(
    entry: dict,
    client: httpx.AsyncClient,
    tls_key: str,
    semaphore: asyncio.Semaphore,
    stub_ips: set = None,
) -> None:
    """TLS 阶段：将结果就地写入 entry。"""
    if entry["dns_fake"] is not False:
        return
    async with semaphore:
        try:
            result = await check_domain_tls(
                entry["domain"], client,
                stub_ips=stub_ips, resolved_ip=entry.get("resolved_ipv4")
            )
        except Exception as e:
            logger.debug("TLS worker failed for %s: %s", entry.get("domain"), e, exc_info=True)
            result = ("[dim]ERR[/dim]", "未知错误", 0.0)
    entry[tls_key] = result


async def _http_worker(
    entry: dict,
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    stub_ips: set = None,
) -> None:
    """HTTP 阶段：将结果就地写入 entry。"""
    if entry["dns_fake"] is not False:
        return
    async with semaphore:
        try:
            result = await check_http_injection(entry["domain"], client, stub_ips=stub_ips)
        except Exception as e:
            logger.debug("HTTP worker failed for %s: %s", entry.get("domain"), e, exc_info=True)
            result = ("[dim]ERR[/dim]", "未知错误")
    entry["http_res"] = result


async def _tcp16_worker(item: dict, semaphore: asyncio.Semaphore) -> list:
    ip   = item["ip"]
    port = int(item.get("port", 443))
    sni  = None if port == 80 else (item.get("sni") or config.FAT_DEFAULT_SNI)
    # 临时：探针纯耗时（不含等待信号量槽位的时间）
    async with semaphore:
        t0 = time.perf_counter()
        _alive_str, status, detail, _rtt = await probe_tcp_16_20(ip, port, sni)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)

    asn_raw = str(item.get("asn", "")).strip()
    asn_str = (
        f"AS{asn_raw}"
        if asn_raw and not asn_raw.upper().startswith("AS")
        else asn_raw.upper()
    ) or "-"

    elapsed_s = f"{elapsed_ms / 1000:.1f}秒"
    detail = f"{detail} | {elapsed_s}" if detail else elapsed_s

    return [item["id"], asn_str, item["provider"], status, detail]


# ── 进度条辅助函数 ─────────────────────────────────────────────────────

async def _run_with_progress(tasks: list, description: str) -> list:
    results = []
    total = len(tasks)
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        task_id = progress.add_task(description, total=total)
        for future in asyncio.as_completed(tasks):
            result = await future
            results.append(result)
            done = len(results)
            progress.update(task_id, completed=done, description=f"{description} ({done}/{total})...")
    return results


async def _run_phase_with_progress(tasks: list, description: str) -> None:
    total = len(tasks)
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        task_id = progress.add_task(description, total=total)
        for completed, future in enumerate(asyncio.as_completed(tasks), 1):
            await future
            progress.update(task_id, completed=completed, description=f"{description} ({completed}/{total})...")


# ── 测试 2：域名 ────────────────────────────────────────────────────────────

async def run_domains_test(semaphore: asyncio.Semaphore, stub_ips: set, domains: list) -> dict:
    """测试 2：TLS1.3 IPv4 → TLS1.2 → HTTP 注入。"""
    console.print(
        f"\n[bold]域名可用性检测[/bold]  "
        f"[dim]目标：{len(domains)} | IP：{'IPv6' if config.IP_VERSION == 'ipv6' else 'IPv4'} | 超时：{config.CONNECT_TIMEOUT}秒[/dim]\n"
    )

    table = Table(show_header=True, header_style="bold magenta", border_style="dim")
    table.add_column("域名",   style="cyan", no_wrap=True, width=18)
    table.add_column("HTTP",    justify="center")
    table.add_column("TLS1.2",  justify="center")
    table.add_column("TLS1.3",  justify="center")
    table.add_column("详情",  style="dim", no_wrap=True)

    # 阶段 0：DNS 解析
    entries = await _run_with_progress(
        [_resolve_worker(d, semaphore, stub_ips) for d in domains],
        "阶段 0/3：DNS 解析..."
    )

    client_t13 = create_dpi_client("TLSv1.3")
    client_t12 = create_dpi_client("TLSv1.2")
    client_http = create_dpi_client()

    try:
        await _run_phase_with_progress(
            [_tls_worker(e, client_t13, "t13v4_res", semaphore, stub_ips) for e in entries],
            "阶段 1/3：TLS 1.3..."
        )
        await _run_phase_with_progress(
            [_tls_worker(e, client_t12, "t12_res", semaphore, stub_ips) for e in entries],
            "阶段 2/3：TLS 1.2..."
        )
        await _run_phase_with_progress(
            [_http_worker(e, client_http, semaphore, stub_ips) for e in entries],
            "阶段 3/3：HTTP..."
        )
    finally:
        await client_t13.aclose()
        await client_t12.aclose()
        await client_http.aclose()

    rows = sorted([build_domain_row(e) for e in entries], key=lambda x: x[0])
    dns_fail_count = 0
    no_ipv6_count = 0     # 因「不支持 IPv6」导致的 DNS FAIL——不是解析器故障
    isp_stubs = {}
    local_stubs = {}
    fakeip_stubs = {}

    for r in rows:
        resolved_ip = r[5] if len(r) > 5 else None
        if resolved_ip:
            ftype = get_fake_ip_type(resolved_ip)
            if ftype != "fakeip" and stub_ips and resolved_ip in stub_ips:
                ftype = "isp"

            if ftype == "isp":
                isp_stubs[resolved_ip] = isp_stubs.get(resolved_ip, 0) + 1
            elif ftype == "local":
                local_stubs[resolved_ip] = local_stubs.get(resolved_ip, 0) + 1
            elif ftype == "fakeip":
                fakeip_stubs[resolved_ip] = fakeip_stubs.get(resolved_ip, 0) + 1

        if any("DNS FAIL" in r[col] for col in (1, 2, 3)):
            dns_fail_count += 1
            if "不支持 IPv6" in (r[4] if len(r) > 4 else ""):
                no_ipv6_count += 1

    for r in rows:
        table.add_row(*r[:5])
    console.print(table)

    # 因缺少 IPv6（无 AAAA/v6 已禁用）导致的 DNS FAIL——不是解析器问题，
    # DoH 建议不适用于它 → 不显示该信息块
    real_dns_fail = dns_fail_count - no_ipv6_count
    if isp_stubs or local_stubs or fakeip_stubs or real_dns_fail > 0:
        console.print("\n[bold yellow][i][!] DNS 解析信息：[/bold yellow]")

        if fakeip_stubs:
            total_fake = sum(fakeip_stubs.values())
            console.print(f"流量被 Fake-IP 拦截：[green]{total_fake}[/green] 个域名")

        if isp_stubs:
            total_isp = sum(isp_stubs.values())
            if len(isp_stubs) <= 3:
                ips_text = [f"[red]{ip}[/red]" for ip in isp_stubs]
                console.print(f"DNS 返回运营商拦截页 IP（{', '.join(ips_text)}）：{total_isp} 个域名")
            else:
                console.print(f"DNS 返回运营商拦截页 IP：[red]{total_isp}[/red] 个域名")

        if local_stubs:
            total_local = sum(local_stubs.values())
            if len(local_stubs) <= 3:
                ips_text = [f"[yellow]{ip}[/yellow]" for ip in local_stubs]
                console.print(f"DNS 返回本地 IP（AdGuard/hosts 在生效？）({', '.join(ips_text)})：{total_local} 个域名")
            else:
                console.print(f"DNS 返回本地 IP（AdGuard/hosts/Pi-hole？）：[yellow]{total_local}[/yellow] 个域名")

        if real_dns_fail > 0:
            console.print(f"{real_dns_fail} 个站点出现 DNS FAIL")

        if isp_stubs or real_dns_fail > 0:
            console.print("[yellow]建议：在您的设备和路由器上配置 DoH[/yellow]\n")
            console.print("配置完成后请清除 DNS 缓存：")
            console.print("Windows: [dim]ipconfig /flushdns[/dim]")
            console.print("MacOS: [dim]sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder[/dim]")
            console.print("Linux: [dim]sudo resolvectl flush-caches[/dim]\n")

    # 按列统计：OK 和合法的 REDIR 计为成功
    def _col_ok(col: int) -> int:
        return sum(1 for r in rows if ProbeStatus.is_ok(r[col]))

    stats_extra = {
        "http_ok": _col_ok(1),
        "t12_ok":  _col_ok(2),
        "t13_ok":  _col_ok(3),
    }
    stats_extra["blocked"] = sum(1 for r in rows if any(ProbeStatus.is_blocked(r[c]) for c in (1, 2, 3)))
    return {
        "total":    len(domains),
        "ok":       sum(1 for r in rows if ProbeStatus.is_ok(r[3]) or ProbeStatus.is_ok(r[2])),
        "timeout":  sum(1 for r in rows if ProbeStatus.TIMEOUT.value in r[3] or ProbeStatus.TIMEOUT.value in r[2]),
        "dns_fail": sum(1 for r in rows if ProbeStatus.DNS_FAIL.value in r[3]),
        **stats_extra,
    }


# ── 测试 3：TCP 16-20KB ───────────────────────────────────────────────────────

async def run_tcp_test(semaphore: asyncio.Semaphore, tcp_items: list) -> dict:
    """测试 3：FAT-header TCP 封锁。"""
    console.print(
        f"\n[bold]TCP 16-20KB 封锁检测[/bold]  "
        f"[dim]目标：{len(tcp_items)} | 超时：{config.FAT_CONNECT_TIMEOUT}秒[/dim]"
    )

    table = Table(show_header=True, header_style="bold magenta", border_style="dim")
    table.add_column("ID",        style="white")
    table.add_column("ASN",       style="yellow")
    table.add_column("运营商", style="cyan")
    table.add_column("状态",    justify="center")
    table.add_column("详情",    style="dim")

    tcp_results = await _run_with_progress(
        [_tcp16_worker(item, semaphore) for item in tcp_items],
        "检测中..."
    )

    def _provider_group(provider_str: str) -> str:
        clean = re.sub(r'[^\w\s\.-]', '', provider_str).strip()
        parts = clean.split()
        return parts[0] if parts else clean

    provider_counts: dict = {}
    for row in tcp_results:
        group = _provider_group(row[2])
        provider_counts[group] = provider_counts.get(group, 0) + 1

    def _sort_key(row):
        group = _provider_group(row[2])
        try:
            id_num = int(row[0].split('-')[-1])
        except (ValueError, IndexError):
            id_num = 99999
        return (-provider_counts.get(group, 0), group, id_num)

    tcp_results.sort(key=_sort_key)

    passed  = sum(1 for r in tcp_results if "OK"       in r[3])
    blocked = sum(1 for r in tcp_results if "DETECTED" in r[3])
    mixed   = sum(1 for r in tcp_results if "MIXED"    in r[3])

    for r in tcp_results:
        table.add_row(*r[:5])
    console.print(table)

    if mixed > 0:
        console.print("[dim]结果不一致表明运营商的 DPI 存在负载均衡[/dim]")

    return {"total": len(tcp_items), "ok": passed, "blocked": blocked, "mixed": mixed}

# ── 测试 4：为 ASN 查找白名单 SNI ──────────────────────────────────────────

_DEFAULT_SNI_BATCH_SIZE = 5
_DEFAULT_SNI_TOP_N = 3


async def run_whitelist_sni_test(semaphore: asyncio.Semaphore, tcp_items: list, whitelist_sni: list) -> None:
    """测试 4：为 ASN 查找白名单 SNI。

    算法：
      1. 取所有 443 端口的 IP。
      2. 基线检测——为每个 AS 找出 DETECTED 的 IP。
         若 AS 有多个 IP——取 RTT 最小的 DETECTED。
      3. 对每个 DETECTED 的 AS，按 _SNI_BATCH_SIZE 分批遍历 SNI：
         - 整批并行启动，
         - 等待该批全部任务完成，
         - 从返回 OK 的里面取文件中顺序最靠前的。
      4. 进度用一行可覆盖刷新的文本显示（通过 \\r).
         每个 AS 的结果一完成就单独打印一行。
    """
    port443_items = [item for item in tcp_items if int(item.get("port", 443)) == 443]

    if not port443_items:
        console.print("[yellow]没有 443 端口的目标，无法进行白名单 SNI 测试。[/yellow]")
        return

    # 构建 SNI 索引 -> 文件中的序号（从 1 起）
    sni_index: dict = {}
    clean_sni_list = []
    num = 0
    for line in whitelist_sni:
        s = line.strip()
        if s and not s.startswith('#'):
            num += 1
            sni_index[s] = num
            clean_sni_list.append(s)

    from collections import defaultdict
    def _strip_as_prefix(s: str) -> str:
        u = s.upper()
        return u[2:] if u.startswith("AS") else u

    asn_to_items: dict = defaultdict(list)
    for item in port443_items:
        asn_raw = str(item.get("asn", "")).strip()
        asn_key = _strip_as_prefix(asn_raw) if asn_raw else item["ip"]
        asn_to_items[asn_key].append(item)

    batch_size_initial = getattr(config, "SNI_BATCH_SIZE", _DEFAULT_SNI_BATCH_SIZE)
    console.print(
        f"\n[bold]为 ASN 查找白名单 SNI[/bold]  "
        f"[dim]AS：{len(asn_to_items)} | IP：{len(port443_items)}"
        f" | SNI：{len(clean_sni_list)} | 批次：{batch_size_initial}[/dim]"
    )

    # ── 阶段 1：全部 IP 的基线检测 ─────────────────────────────────────
    async def _base_worker(item: dict) -> dict:
        ip      = item["ip"]
        sni     = item.get("sni") or config.FAT_DEFAULT_SNI
        asn_raw = str(item.get("asn", "")).strip()
        asn_str = (
            f"AS{asn_raw}"
            if asn_raw and not asn_raw.upper().startswith("AS")
            else asn_raw.upper()
        ) or "-"
        asn_key = _strip_as_prefix(asn_raw) if asn_raw else ip
        alive_str, status, detail, rtt = await check_tcp_16_20_with_rtt(ip, 443, sni, semaphore)
        return {
            "item":     item,
            "id":       item.get("id", ip),
            "asn_str":  asn_str,
            "asn_key":  asn_key,
            "provider": item["provider"],
            "alive":    alive_str,
            "status":   status,
            "detail":   detail,
            "rtt":      rtt,
        }

    base_rows = await _run_with_progress(
        [_base_worker(item) for item in port443_items],
        "阶段 1/2：基线检测...",
    )

    # 为每个 AS 选择 RTT 最小的 DETECTED IP
    asn_candidate: dict = {}
    for row in base_rows:
        if "DETECTED" not in row["status"]:
            continue
        ak = row["asn_key"]
        if ak not in asn_candidate:
            asn_candidate[ak] = row
        else:
            prev_rtt = asn_candidate[ak]["rtt"] or 9999
            curr_rtt = row["rtt"] or 9999
            if curr_rtt < prev_rtt:
                asn_candidate[ak] = row

    detected_rows = list(asn_candidate.values())

    if not detected_rows:
        console.print("[green]没有 AS 被封锁——无需遍历 SNI。[/green]")
        return


    total_sni  = len(clean_sni_list)
    print_lock = asyncio.Lock()

    batch_size = getattr(config, "SNI_BATCH_SIZE", _DEFAULT_SNI_BATCH_SIZE)
    top_n = getattr(config, "SNI_TOP_N", _DEFAULT_SNI_TOP_N)
    console.print(
        f"[dim]阶段 2/2：为 {len(detected_rows)} 个 AS 并行遍历 SNI "
        f"（批次 {batch_size}，前 {top_n} 个）...[/dim]\n"
    )

    # ── 单个 AS 的工作协程 ──────────────────────────────────────────────────────
    async def _probe_as(row: dict) -> bool:
        """为单个 AS 并行遍历 SNI。只要找到一个就返回 True。"""
        ip       = row["item"]["ip"]
        asn_str  = row["asn_str"]
        provider = row["provider"]
        hint     = row["rtt"]

        found: list      = []   # (label, num)
        ban_detected     = False
        ban_detail       = ""

        # 步骤 0：不带 SNI
        try:
            _a, st0, d0, _rtt = await check_tcp_16_20(ip, 443, "", semaphore, hint_rtt=hint)
            if "OK" in st0:
                found.append(("（无 SNI）", 0))
            elif "DETECTED" not in st0 and "at " not in d0:
                ban_detected = True
                ban_detail   = st0
        except Exception as e:
            logger.debug("Probe without SNI failed for %s: %s", ip, e, exc_info=True)

        if len(found) < top_n and not ban_detected:
            batches = [
                clean_sni_list[i:i + batch_size]
                for i in range(0, total_sni, batch_size)
            ]

            for batch in batches:
                if len(found) >= top_n:
                    break

                async def _one(sni: str):
                    _a, s, d, _rtt = await check_tcp_16_20(ip, 443, sni, semaphore, hint_rtt=hint)
                    return sni, s, d

                results = await asyncio.gather(
                    *[_one(sni) for sni in batch],
                    return_exceptions=True
                )

                # 如果整批都是 connect 层失败（没有 "at Xkb" 且不是 DETECTED）——判定为封禁
                connect_fails = sum(
                    1 for res in results
                    if not isinstance(res, tuple)
                    or ("OK" not in res[1] and "DETECTED" not in res[1] and "at " not in res[2])
                )
                if connect_fails == len(batch):
                    ban_detected = True
                    for res in results:
                        if isinstance(res, tuple):
                            ban_detail = res[1]
                            break
                    break

                # 按文件顺序收集 OK
                for sni in batch:
                    if len(found) >= top_n:
                        break
                    for res in results:
                        if isinstance(res, tuple) and res[0] == sni and "OK" in res[1]:
                            found.append((sni, sni_index.get(sni, 0)))
                            break

        async with print_lock:
            if found:
                parts = []
                for label, n in found:
                    safe  = label
                    n_str = f" [dim]#{n}[/dim]" if n else ""
                    parts.append(f"[bold green]{safe}[/bold green]{n_str}")
                suffix = "  [dim yellow]⚠ 之后被封禁[/dim yellow]" if ban_detected else ""
                console.print(
                    f"  [cyan]{provider}[/cyan] [dim]{asn_str}[/dim]  "
                    f"[green]✓[/green] {'  '.join(parts)}{suffix}"
                )
            elif ban_detected:
                import re as _re
                clean_st = _re.sub(r'\[.*?\]', '', ban_detail).strip()
                console.print(
                    f"  [cyan]{provider}[/cyan] [dim]{asn_str}[/dim]  "
                    f"[yellow]⚠ 封禁/速率限制[/yellow] [dim]({clean_st})[/dim]"
                )
            else:
                console.print(
                    f"  [cyan]{provider}[/cyan] [dim]{asn_str}[/dim]  "
                    f"[red]× 未找到 SNI[/red] [dim]（全部被封锁）[/dim]"
                )

        return bool(found)

    # ── 并行启动全部 AS ─────────────────────────────────────────
    probe_results = await asyncio.gather(
        *[_probe_as(row) for row in sorted(detected_rows, key=lambda r: r["provider"].lower())],
        return_exceptions=True
    )

    found_count = sum(1 for r in probe_results if r is True)

    console.print()
    if found_count > 0:
        console.print(
            f"[green]已找到白名单 SNI：{len(detected_rows)} 个被封锁的 AS 中有 {found_count} 个[/green]"
        )
    else:
        console.print(
            f"[yellow]{len(detected_rows)} 个被封锁的 AS 均未找到白名单 SNI[/yellow]"
        )

# ── 测试 5：Telegram ──────────────────────────────────────────────────────────

async def run_telegram_test(semaphore: asyncio.Semaphore) -> dict:
    console.print("\n[bold]Telegram 可用性检测[/bold]")
    from core.telegram_scanner import run_telegram_test as _run_scanner
    return await _run_scanner(semaphore)
