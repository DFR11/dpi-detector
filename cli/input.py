import asyncio
import sys
from cli.ui import _read_key_sync


async def _readline_cancelable() -> str:
    loop = asyncio.get_running_loop()
    try:
        future = loop.run_in_executor(None, sys.stdin.readline)
        result = await future
        return result.rstrip("\n")
    except asyncio.CancelledError:
        raise KeyboardInterrupt from None


def _flush_stdin() -> None:
    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        try:
            import msvcrt
            while msvcrt.kbhit():
                msvcrt.getwch()
        except Exception:
            pass


async def _read_key_cancelable() -> str:
    """读取单个按键；若 stdin 不是终端，则读取一行输入（回退方案）。"""
    loop = asyncio.get_running_loop()
    if sys.stdin.isatty():
        return (await loop.run_in_executor(None, _read_key_sync)).lower()
    return (await _readline_cancelable()).strip().lower()


def _selection_flags(selection: str) -> tuple:
    """将选择字符串（'0123'...）拆解为各测试的运行标志。"""
    run_net_info  = "0" in selection   # 测试 0：网络与系统信息
    run_dns_avail = "1" in selection   # 测试 1：DNS 服务器可用性
    run_domains   = "2" in selection   # 测试 2：域名可用性（TLS/HTTP）
    run_tcp       = "3" in selection   # 测试 3：TCP 16-20KB 封锁
    run_wl_sni    = "4" in selection   # 测试 4：ASN 的白名单 SNI
    run_telegram  = "5" in selection   # 测试 5：Telegram
    run_legend    = "6" in selection   # 测试 6：图例说明
    only_legend   = run_legend and not any([
        run_net_info, run_dns_avail, run_domains, run_tcp, run_wl_sni, run_telegram
    ])
    return (run_net_info, run_dns_avail, run_domains, run_tcp,
            run_wl_sni, run_telegram, run_legend, only_legend)
