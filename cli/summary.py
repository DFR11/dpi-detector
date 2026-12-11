from typing import Optional, List, Tuple
from rich.cells import cell_len
from rich.table import Table
from cli.console import console
from core.telegram_scanner import _fmt_speed as _tg_fmt, _fmt_size as _tg_size


def _format_summary(
    run_dns_avail: bool,
    run_domains: bool,
    run_tcp: bool,
    run_telegram: bool,
    domain_stats,
    tcp_stats,
    telegram_stats=None,
    dns_avail_stats=None,
) -> Optional[Table]:
    """构建扫描结果汇总表。"""
    items: List[Tuple[str, str]] = []

    # ── 测试 1：DNS 可用性 ───────────────────────────────────────────────
    if run_dns_avail:
        if dns_avail_stats:
            d = dns_avail_stats
            doh_color = "green" if d["doh_ok"] == d["doh_total"] else (
                "red" if d["doh_ok"] == 0 else "yellow"
            )
            udp_color = "green" if d["udp_ok"] == d["udp_total"] else (
                "red" if d["udp_ok"] == 0 else "yellow"
            )
            dot_ok, dot_total = d.get("dot_ok", 0), d.get("dot_total", 0)
            dot_color = "green" if dot_ok == dot_total else (
                "red" if dot_ok == 0 else "yellow"
            )
            dns_parts = [f"[{doh_color}]{d['doh_ok']}/{d['doh_total']} DoH[/{doh_color}]"]
            if dot_total:
                dns_parts.append(f"[{dot_color}]{dot_ok}/{dot_total} DoT[/{dot_color}]")
            dns_parts.append(f"[{udp_color}]{d['udp_ok']}/{d['udp_total']} UDP[/{udp_color}]")
            items.append(("DNS 可用性", "  ".join(dns_parts)))
            if d.get("hijacked_brands"):
                total_r = d.get("resolvers_total", 0)
                if total_r and len(d["hijacked_brands"]) >= total_r:
                    items.append(("解析器篡改", "[red]全部[/red]"))
                else:
                    items.append(("解析器篡改",
                        f"[red]{', '.join(d['hijacked_brands'])}[/red]"))
            else:
                items.append(("解析器篡改", "[dim]—[/dim]"))
            if d.get("subst_total"):
                fi = d.get("fakeip_sub", 0)
                if fi:
                    items.append(("FakeIP 响应",
                        f"[magenta]{fi}/{d['subst_total']}[/magenta] 个 UDP 解析器"))
                rest = d.get("subst_sub", 0) - fi
                if rest > 0:
                    color = "red" if rest == d["subst_total"] else "yellow"
                    items.append(("响应篡改",
                        f"[{color}]{rest}/{d['subst_total']}[/{color}] 个 UDP 解析器"))
                elif not fi:
                    items.append(("响应篡改",
                        f"[green]0/{d['subst_total']}[/green] 个 UDP 解析器"))
        else:
            items.append(("DNS 可用性", "[dim]—[/dim]"))

    # ── 测试 2：域名 ────────────────────────────────────────────────────────
    if domain_stats:
        d = domain_stats

        def _stat(label, ok):
            color = "green" if ok == d["total"] else ("red" if ok == 0 else "yellow")
            return f"[{color}]{ok}/{d['total']} {label}[/{color}]"

        items.append(("域名",
            _stat("HTTP", d["http_ok"])
            + f"  {_stat('TLS1.2', d['t12_ok'])}"
            + f"  {_stat('TLS1.3', d['t13_ok'])}"))

    # ── 测试 3：TCP 16-20KB ───────────────────────────────────────────────────
    if tcp_stats:
        t = tcp_stats
        pct = int(t["ok"] / t["total"] * 100) if t["total"] else 0
        value = (
            f"[green]√ {t['ok']}/{t['total']} OK[/green]"
            + (f"  [red]× {t['blocked']} 封锁[/red]" if t['blocked'] else "")
            + (f"  [yellow]≈ {t['mixed']} 不一致[/yellow]" if t['mixed'] else "")
            + f"  [dim]({pct}% OK)[/dim]"
        )
        items.append(("TCP 16-20KB", value))

    # ── 测试 5：Telegram ──────────────────────────────────────────────────────
    if run_telegram and telegram_stats:
        t = telegram_stats
        dl_data = t.get("download", {})
        ul_data = t.get("upload", {})
        dc_r, dc_t = t.get("dc_reachable", 0), t.get("dc_total", 0)

        def _fmt_tg(label, data, speed_key, size_key):
            st   = data.get("status")
            avg  = data.get(speed_key, 0)
            size = data.get(size_key, 0)
            drop = data.get("drop_at_sec")
            if st == "ok":
                raw_st, color = "OK", "green"
            elif st == "stalled":
                raw_st, color = "限速+中断", "yellow"
            elif st == "slow":
                raw_st, color = "限速", "yellow"
            elif st == "blocked":
                raw_st, color = "不可用", "red"
            else:
                raw_st, color = "错误", "red"
            metrics = f"平均 {_tg_fmt(avg)}，{_tg_size(size)}"
            if drop:
                metrics += f"，在 {drop}秒时中断"
            padded_st = raw_st + " " * max(0, 16 - cell_len(raw_st))
            return label, f"[{color}]{padded_st}[/{color}] {metrics}"

        items.append(_fmt_tg("TG 下载", dl_data, "avg_bps", "bytes_total"))
        items.append(_fmt_tg("TG 上传",   ul_data, "bps",     "sent"))
        dc_color = "green" if dc_r == dc_t else ("red" if dc_r == 0 else "yellow")
        items.append(("TG 数据中心", f"[{dc_color}]OK {dc_r}/{dc_t}[/{dc_color}]"))

    if not items:
        return None
    t = Table(show_header=False, box=None, pad_edge=False)
    t.add_column(no_wrap=True)
    t.add_column()
    for lab, val in items:
        t.add_row(f"[bold]{lab}[/bold]", val)
    return t


def _export_report(result_path: str) -> None:
    """将控制台输出的全部文本保存到文件。"""
    try:
        with open(result_path, "w", encoding="utf-8") as f:
            f.write(console.export_text())
        console.print(f"[dim]结果已保存：[cyan]{result_path}[/cyan][/dim]")
    except Exception as e:
        console.print(f"[yellow]保存文件失败：{e}[/yellow]")
