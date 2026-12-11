"""测试运行编排与交互式重复循环。"""

from typing import Optional
import asyncio
import os
import sys
import logging
from rich.panel import Panel
from rich import box

from utils import config
from cli.console import console, reset_record
from cli.ui import ask_test_selection, print_legend
from cli.input import _flush_stdin, _read_key_cancelable, _selection_flags
from cli.runners import run_domains_test, run_tcp_test, run_whitelist_sni_test, run_telegram_test
from core.dns_scanner import check_dns_availability, collect_stub_ips_silently, probe_resolver_ip
from utils.network import is_local_or_relay_ip
from utils.files import get_base_dir
from utils.system_check import get_system_dns, detect_bypass_tools
from cli.netinfo import _fetch_public_ips, _fetch_ip_info, _net_info_panel, _is_tun_name
from cli.summary import _format_summary, _export_report
from app.banner import header_render

logger = logging.getLogger(__name__)


async def fetch_network_panel() -> Optional[Panel]:
    """收集测试 0（「网络与系统信息」）的信息并构建 Panel。"""
    dns_info = get_system_dns()
    bypass   = detect_bypass_tools()
    try:
        ips_data = await _fetch_public_ips()
    except Exception:
        ips_data = {"v4": (None, None), "v6": (None, None)}

    v4_ip, v4_ttlb = ips_data.get("v4", (None, None))
    v6_ip, v6_ttlb = ips_data.get("v6", (None, None))

    if not v4_ip and not v6_ip:
        info = {
            "v4": {"ip": "timeout", "ttlb_ms": "timeout"},
            "v6": {"ip": "timeout", "ttlb_ms": "timeout"},
        }
        return _net_info_panel(info, dns_info, bypass)

    info = {
        "v4": {"ip": v4_ip, "ttlb_ms": v4_ttlb} if v4_ip else None,
        "v6": {"ip": v6_ip, "ttlb_ms": v6_ttlb} if v6_ip else None,
    }

    # 对找到的 IP 查询 Cymru（并行）
    v4_task = _fetch_ip_info(v4_ip) if v4_ip else None
    v6_task = _fetch_ip_info(v6_ip) if v6_ip else None

    v4_extra, v6_extra = await asyncio.gather(
        v4_task if v4_task else asyncio.sleep(0),
        v6_task if v6_task else asyncio.sleep(0)
    )

    if info.get("v4") and isinstance(v4_extra, dict):
        info["v4"].update({k: (v if v is not None else "timeout") for k, v in v4_extra.items()})
        for k in ("subnet", "org", "cc"):
            info["v4"].setdefault(k, "timeout")
    if info.get("v6") and isinstance(v6_extra, dict):
        info["v6"].update({k: (v if v is not None else "timeout") for k, v in v6_extra.items()})
        for k in ("subnet", "org", "cc"):
            info["v6"].setdefault(k, "timeout")

    # 路由器 / VPN 的上游：查询本地中继
    gw = dns_info.get("gateway")
    active_ips = [ip for ip, _ in dns_info.get("active", [])]
    candidates = []
    for ip in active_ips:
        if is_local_or_relay_ip(ip) and ip not in candidates:
            candidates.append(ip)
    if gw and is_local_or_relay_ip(gw) and gw not in candidates:
        candidates.append(gw)

    up = None
    for cand in candidates:
        try:
            up = await probe_resolver_ip(cand)
            if up:
                break
        except Exception:
            pass

    if up:
        org = ""
        try:
            up_info = await _fetch_ip_info(up)
            org = up_info.get("org") or ""
        except Exception:
            pass
        a_name = dns_info.get("active_name") or ""
        label = "Upstream VPN" if _is_tun_name(a_name) else "路由器解析器"
        dns_info["upstream"] = up + (f" ({org})" if org else "")
        dns_info["upstream_label"] = label
    return _net_info_panel(info, dns_info, bypass)


async def execute_test_suite(
    selection: str,
    domains: list,
    tcp_items: list,
    whitelist_sni: list,
    result_path: Optional[str] = None,
) -> None:
    """运行所选测试，输出汇总，并在需要时导出报告。"""
    (run_net_info, run_dns_avail, run_domains, run_tcp,
     run_wl_sni, run_telegram, run_legend, only_legend) = _selection_flags(selection)

    reset_record()
    semaphore = asyncio.Semaphore(config.MAX_CONCURRENT)

    # ── 域名测试用的 stub 占位 IP ──
    stub_ips: set = set()
    if run_domains:
        try:
            stub_ips = await asyncio.wait_for(
                collect_stub_ips_silently(),
                timeout=config.STUB_IPS_TIMEOUT,
            )
        except (TimeoutError, asyncio.TimeoutError):
            stub_ips = set()

    # ── 测试 0：网络与系统信息 ──
    if run_net_info:
        panel = None
        try:
            if sys.stdout.isatty():
                with console.status("正在获取网络数据...", spinner="line", spinner_style="cyan"):
                    panel = await asyncio.wait_for(fetch_network_panel(), timeout=10.0)
            else:
                panel = await asyncio.wait_for(fetch_network_panel(), timeout=10.0)
        except Exception as e:
            logger.debug("Failed to build network panel: %s", e, exc_info=True)
            panel = None
        if panel:
            console.print(panel)
        else:
            console.print("[yellow]网络信息不可用。[/yellow]")
        if run_dns_avail or run_domains or run_tcp or run_wl_sni or run_telegram:
            await asyncio.sleep(2.0)

    # ── 测试 1：DNS 服务器可用性 ──
    dns_avail_stats = None
    if run_dns_avail:
        dns_avail_stats = await check_dns_availability()

    # ── 测试 2：域名 ──
    domain_stats = None
    if run_domains:
        domain_stats = await run_domains_test(semaphore, stub_ips, domains)

    # ── 测试 3：TCP 16-20KB ──
    tcp_stats = None
    if run_tcp:
        tcp_stats = await run_tcp_test(semaphore, tcp_items)

    # ── 测试 4：白名单 SNI ──
    if run_wl_sni:
        if whitelist_sni:
            await run_whitelist_sni_test(semaphore, tcp_items, whitelist_sni)
        else:
            console.print("[yellow]whitelist_sni.txt 文件为空或未找到 — 已跳过测试 5。[/yellow]")

    # ── 测试 5：Telegram ──
    telegram_stats = None
    if run_telegram:
        telegram_stats = await run_telegram_test(semaphore)

    # ── 测试 6：图例说明 ──
    if run_legend and not only_legend:
        print_legend()

    # ── 最终汇总 ──
    console.print()
    summary_table = _format_summary(
        run_dns_avail=run_dns_avail,
        run_domains=run_domains,
        run_tcp=run_tcp,
        run_telegram=run_telegram,
        domain_stats=domain_stats,
        tcp_stats=tcp_stats,
        telegram_stats=telegram_stats,
        dns_avail_stats=dns_avail_stats,
    )
    if summary_table is not None:
        console.print(Panel(
            summary_table,
            title="[bold]汇总[/bold]",
            border_style="cyan",
            padding=(0, 1),
            expand=False,
        ))

    if result_path:
        _export_report(result_path)


async def run_orchestrator_loop(
    initial_selection: str,
    header: dict,
    domains: list,
    tcp_items: list,
    whitelist_sni: list,
    result_path: Optional[str] = None,
    is_batch: bool = False,
) -> None:
    """主循环：运行测试并显示交互式重复菜单。"""
    selection = initial_selection

    while True:
        await execute_test_suite(
            selection=selection,
            domains=domains,
            tcp_items=tcp_items,
            whitelist_sni=whitelist_sni,
            result_path=result_path,
        )

        if is_batch:
            break

        console.print(Panel(
            "[bold white not dim on dark_green]  Enter  [/] 重复   "
            "[bold white not dim on dark_blue]  M  [/] 菜单   "
            "[bold white not dim on yellow]  S  [/] 导出   "
            "[bold white not dim on dark_red]  Q  [/] 退出",
            style="dim", box=box.HORIZONTALS,
        ))
        _flush_stdin()

        should_repeat = False
        while not should_repeat:
            try:
                key = await _read_key_cancelable()
            except KeyboardInterrupt:
                raise

            if key in ("m", "ь", "v", "м"):
                console.print()
                while True:
                    selection = await ask_test_selection(header_state=header)
                    (_, _, _, _, _, _, _, only_legend) = _selection_flags(selection)
                    if not only_legend:
                        break
                    print_legend()
                    console.print("\n按 [bold green]\\[Enter][/bold green] 返回菜单...")
                    _flush_stdin()
                    try:
                        await _read_key_cancelable()
                    except KeyboardInterrupt:
                        raise
                    console.print()
                _flush_stdin()
                should_repeat = True

            elif key in ("q", "й"):
                raise SystemExit(0)

            elif key in ("s", "ы"):
                if not result_path:
                    result_path = os.path.join(get_base_dir(), "dpi_detector_results.txt")
                _export_report(result_path)
                continue

            elif key in ("enter", "\r", "\n", ""):
                should_repeat = True

            else:
                console.print("[yellow]按 [Enter] 重复，[M]/[V] 打开菜单，[S] 导出，[Q] 退出[/yellow]")

        console.print()
