import asyncio
import os
import re
import sys
from urllib.parse import urlparse

from cli.console import console, supports_vt
from utils import config
from utils.error_classifier import clean_detail


# 终端原始属性（raw/cbreak 之前）— 用于退出时恢复
_SAVED_TERMIOS = None


def _save_termios() -> None:
    """首次进入 raw/cbreak 时保存 stdin 的原始属性。"""
    global _SAVED_TERMIOS
    if os.name == "nt" or _SAVED_TERMIOS is not None:
        return
    try:
        import termios
        _SAVED_TERMIOS = termios.tcgetattr(sys.stdin.fileno())
    except Exception:
        pass


def restore_terminal() -> None:
    """恢复终端的原始属性。

    raw/cbreak（setraw/setcbreak）会关闭 ECHO 与 ICANON。若进程
    通过 os._exit 退出（fast_exit_handler 中的 Ctrl+C、严重错误），
    含 tcsetattr 的 finally 不会执行 — 控制台将失去输入回显。
    在异常退出前调用。"""
    if os.name == "nt" or _SAVED_TERMIOS is None:
        return
    try:
        import termios
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, _SAVED_TERMIOS)
    except Exception:
        pass


def clean_hostname(url_or_domain: str) -> str:
    """仅保留域名或 IP（去除协议、路径与端口）。支持 IPv6。"""
    s = url_or_domain.strip().lower()
    if "://" not in s and "[" not in s and s.count(":") >= 2:
        return s
    if "://" not in s:
        s = "http://" + s
    parsed = urlparse(s)
    host = parsed.hostname
    if host:
        return host
    netloc = parsed.netloc or s
    return netloc.split("/")[0].strip("[]")


def _clean_status(status: str) -> str:
    """UNKNOWN 状态：从单元格中移除重复的错误类型。"""
    if "UNKNOWN" in status:
        return re.sub(r"\s*\[dim\][^\]]+\[/dim\]", "", status).strip()
    return status


def build_domain_row(entry: dict) -> list:
    """根据 entry 组装域名表格的一行。"""
    domain = entry["domain"]
    http_status,  http_detail               = entry["http_res"]
    t12_status,   t12_detail,  t12_elapsed  = entry["t12_res"]
    t13_status,   t13_detail,  t13_elapsed  = entry["t13v4_res"]

    # UNKNOWN 状态：从单元格中移除错误类型 — 说明见详情列
    t12_status = _clean_status(t12_status)
    t13_status = _clean_status(t13_status)
    http_status = _clean_status(http_status)

    # 各协议的问题 — 每条占一行；时间仅在全部正常时显示
    details = []
    # HTTP REDIR（无论指向何处）— 不算问题，不写该行
    http_ok = "[green]" in http_status or "REDIR" in http_status
    t12_ok  = "[green]" in t12_status or "NO TLS1.3" in t12_status
    t13_ok  = "[green]" in t13_status or "NO TLS1.3" in t13_status

    # 各协议的问题：2–3 列相同 → 合并为一行，
    # 不同 → 每条一行并带协议前缀
    problems = []
    if not http_ok:
        hd = clean_detail(http_detail)
        if hd:
            hd = re.sub(r"^HTTP\s+", "", hd)   # "HTTP 451" → "451"（已有前缀）
            problems.append(("HTTP", hd))
    if not t12_ok:
        d = clean_detail(t12_detail)
        if d:
            problems.append(("T1.2", d))
    if not t13_ok:
        d = clean_detail(t13_detail)
        if d:
            problems.append(("T1.3", d))

    # 仅一列出错 → 只写描述（不带 "T1.2:" 前缀），
    # 多列出错 → 带前缀，以便看清哪一列失败
    single = len(problems) == 1
    grouped = {}
    for proto, d in problems:
        grouped.setdefault(d, []).append(proto)
    for d, protos in grouped.items():
        if single:
            details.append(d)          # 仅一列 — 不带前缀
        elif len(protos) == 1:
            details.append(f"{protos[0]}:{d}")   # 错误不同 — 标明列
        else:
            details.append(d)          # 错误相同 — 不带前缀

    if http_ok and t12_ok and t13_ok:
        times = [t for t in (t12_elapsed, t13_elapsed) if t > 0]
        if times:
            details.append(f"{min(times):.1f}s")

    return [domain, http_status, t12_status, t13_status, "\n".join(details), entry["resolved_ipv4"]]


# 菜单中的并发数预设（↑↓ 循环切换）— 来自 config.yml
CONCURRENCY_PRESETS = list(getattr(config, "CONCURRENCY_PRESETS", [1, 5, 20, 50, 100]))

_MENU_OPTIONS = [
    ("0", "网络与系统信息"),
    ("1", "检测 DNS 服务器可用性"),
    ("2", "检测域名可用性"),
    ("3", "检测 TCP 16–20 KB 封锁"),
    ("4", "查找 ASN 的白名单 SNI"),
    ("5", "检测 Telegram（限速/封锁）"),
    ("6", "状态图例说明（帮助）"),
]

_MENU_BODY = (
    "\n[bold]要运行哪些测试？[/bold]\n"
    + "".join(f"  [cyan]{d}[/cyan]    — {label}\n" for d, label in _MENU_OPTIONS)
    + "  [cyan]123[/cyan] — [dim]（默认）[/dim]"
)
# 菜单提示行 — 各边框（横幅、信息、菜单）宽度的基准
_MENU_HINT = (
    "  [bold white on dark_cyan] ↑↓ [/] 行 │ "
    "[bold white on dark_cyan] ←→ [/] 修改 │ "
    "[bold white on dark_cyan] 0-6 [/] 测试 │ "
    "[bold white on dark_green] Enter [/] 启动 │ "
    "[bold white on dark_red] Q [/] 退出"
)

# 各边框的统一宽度 — 以菜单提示行宽度为基准，
# 但中文提示更短，须保证不小于菜单内容所需宽度，否则菜单行折行
# 会使重绘行数算错。+4 为 Panel 边框（2）与左右内边距（2）。
from rich.cells import cell_len
from rich.text import Text


def _pad_to_width(text: str, width: int) -> str:
    """按终端显示宽度（cell_len）右侧填充空格；中文双宽字符按 2 列计。"""
    return text + " " * max(0, width - cell_len(text))


_MENU_CONTENT_W = max(
    [cell_len(f"  ► [ ] {d}. {label}") for d, label in _MENU_OPTIONS]
    + [
        cell_len("  ► " + _pad_to_width("IP 版本", 15) + " ● IPv4   ○ IPv6 (不可用)"),
        cell_len(
            "  ► " + _pad_to_width("并发数", 15) + " "
            + "   ".join(f"○ {p}" for p in CONCURRENCY_PRESETS)
        ),
    ]
)
BOX_W = max(cell_len(Text.from_markup(_MENU_HINT).plain), _MENU_CONTENT_W + 4)


def _valid_selections() -> set:
    from itertools import combinations
    digits = "0123456"
    return {
        "".join(sorted(combo))
        for r in range(1, len(digits) + 1)
        for combo in combinations(digits, r)
    }


def _read_key_sync() -> str:
    """单个按键 → 'left'|'right'|'up'|'down'|'enter'|'esc'|字符。"""
    if os.name == "nt":
        import msvcrt
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):   # 特殊键：第二个代码表示方向
            second = msvcrt.getwch()
            return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(second, "\x00")
        if ch == "\r":
            return "enter"
        if ch in ("\x1b", "\x03"):
            return "esc"
        return ch
    import tty
    import termios
    import select
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    _save_termios()
    try:
        # 使用 setcbreak 而非 setraw：raw 会关闭 OPOST/ONLCR — 读取按键
        # 期间，事件重绘（_draw）打印的 \n 不带 \r，页眉会呈"阶梯状"
        # 错位（在 WSL 上可见）。cbreak 保留输出处理，仅关闭 ICANON/ECHO。
        tty.setcbreak(fd)
        data = os.read(fd, 1)
        if not data:            # EOF（stdin 已关闭）— 正常退出
            return "esc"
        # 完整的 UTF-8 字符（多字节字母，例如 "й"）
        b0 = data[0]
        if b0 & 0xE0 == 0xC0:
            need = 2
        elif b0 & 0xF0 == 0xE0:
            need = 3
        elif b0 & 0xF8 == 0xF0:
            need = 4
        else:
            need = 1
        while len(data) < need:
            more = os.read(fd, 1)
            if not more:
                break
            data += more
        ch = data.decode("utf-8", "replace")
        if ch == "\x1b":
            # 直接从 fd 读完转义序列：os.read 绕过 TextIOWrapper 缓冲
            # （readahead 不会吞掉尾部），每字节 100 毫秒的窗口可容忍
            # 方向键分片到达。
            seq = ch
            while len(seq) < 8 and seq not in ("\x1b[A", "\x1bOA", "\x1b[B",
                                                "\x1bOB", "\x1b[C", "\x1bOC",
                                                "\x1b[D", "\x1bOD"):
                r, _, _ = select.select([fd], [], [], 0.1)
                if not r:
                    break
                nxt = os.read(fd, 1)
                if not nxt:
                    break
                seq += nxt.decode("utf-8", "replace")
            if seq in ("\x1b[A", "\x1bOA"):
                return "up"
            if seq in ("\x1b[B", "\x1bOB"):
                return "down"
            if seq in ("\x1b[C", "\x1bOC"):
                return "right"
            if seq in ("\x1b[D", "\x1bOD"):
                return "left"
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch in ("\x03", "\x04"):
            return "esc"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


async def _ask_selection_line_based(header_state: dict = None) -> str:
    """非终端（管道/CI）回退方案：原有的整行输入。"""
    valid = _valid_selections()
    console.print(_MENU_BODY)
    loop = asyncio.get_running_loop()
    try:
        raw = (await loop.run_in_executor(
            None, lambda: input("\n请输入选择 [123]：")
        )).strip()
    except (EOFError, KeyboardInterrupt, asyncio.CancelledError):
        raise KeyboardInterrupt from None

    if raw == "":
        return "123"
    if raw in valid:
        return raw

    console.print("[yellow]输入无效，将运行测试 1、2、3。[/yellow]")
    return "123"


async def _ask_selection_interactive(header_state: dict = None,
                                     version_task=None) -> str:
    """
        设置界面（终端）：单个区块 — 参数与测试选择。
      ↑↓            — 在所有行间导航（参数 + 测试）
      ←→            — 修改 IP 版本 / 并发数 / 测试复选框
      0-6           — 启用/禁用测试
      Enter         — 运行所选测试（或在光标位于更新项时更新）
      Q / ESC / Й   — 退出（任何状态下）
    header_state — 页眉（横幅 + 延迟加载的版本信息）：
      version_task 任务在后台完成 — _draw 随之重绘。
    写入 config.IP_VERSION 与 config.MAX_CONCURRENT。
    返回 'u' 表示请求更新到新版本。
"""
    from utils import config
    loop = asyncio.get_running_loop()
    valid = _valid_selections()

    def _header_render():
        """横幅（网络信息现为测试 0，不在页眉中）。"""
        if not header_state:
            return None
        return header_state.get("banner")

    def _header_height() -> int:
        if not header_state:
            return 0
        return header_state.get("banner_lines", 0)

    ipv = getattr(config, "IP_VERSION", "ipv4")
    conc = config.MAX_CONCURRENT if config.MAX_CONCURRENT in CONCURRENCY_PRESETS else 50
    tests: set = set()   # 默认不选择任何测试
    cursor = 0          # 当前行（0..1）
    from utils.network import ipv6_supported
    v6_ok = ipv6_supported()   # 系统无 IPv6 时禁止选择该协议族
    if not v6_ok:
        ipv = "ipv4"

    LABEL_W = 15

    def _toggle_test(d: str) -> None:
        """启用/禁用测试 d。"""
        if d in tests:
            tests.discard(d)
        else:
            tests.add(d)

    menu_h = [0]   # 菜单区域高度（面板 + 提示）— 用于擦除

    def _draw(first: bool = False) -> None:
        from rich.panel import Panel
        from rich import box
        if v6_ok:
            ip_opts = (
                f"{'●' if ipv == 'ipv4' else '○'} IPv4   "
                f"{'●' if ipv == 'ipv6' else '○'} IPv6"
            )
        else:
            ip_opts = "● IPv4   [dim]○ IPv6 (不可用)[/dim]"
        conc_opts = "   ".join(
            f"{'●' if p == conc else '○'} {p}" for p in CONCURRENCY_PRESETS
        )
        param_lines = [
            "",
            f"  {'►' if cursor == 0 else ' '} {_pad_to_width('IP 版本', LABEL_W)} {ip_opts}",
            f"  {'►' if cursor == 1 else ' '} {_pad_to_width('并发数', LABEL_W)} {conc_opts}",
        ]
        test_lines = []
        for i, (d, label) in enumerate(_MENU_OPTIONS):
            box_mark = "\\[√]" if d in tests else "[ ]"   # \[√] — 对勾（字面量，非 rich 标签）
            test_lines.append(f"  {'►' if cursor == i + 2 else ' '} {box_mark} {d}. {label}")
        from rich.cells import cell_len
        from rich.text import Text
        # 分隔线 — 位于参数与测试列表之间，按内容宽度
        sep_w = max(cell_len(Text.from_markup(l).plain)
                    for l in param_lines + test_lines) - 2
        PANEL_W = BOX_W   # 各边框的统一宽度 — 以菜单提示行为基准
        lines = param_lines + ["", "  " + "─" * sep_w, ""] + test_lines + [""]
        header = _header_render()
        total = _header_height() + len(lines) + 2 + 1   # 页眉 + 面板 + 提示
        menu_h[0] = len(lines) + 2 + 1
        if not first:
            if supports_vt():
                sys.stdout.write(f"\x1b[{total}A\r\x1b[0J")
                sys.stdout.flush()
            else:
                console.clear()
        if header:
            console.print(header)
        console.print(Panel("\n".join(lines), title="参数与测试选择", box=box.ROUNDED, padding=(0, 1), width=PANEL_W))
        console.print(_MENU_HINT)
        sys.stdout.flush()

    _draw(first=True)
    key_fut = None
    while True:
        # 等待按键，但不阻塞页眉更新（网络信息 / 版本）
        if key_fut is None or key_fut.done():
            key_fut = asyncio.ensure_future(loop.run_in_executor(None, _read_key_sync))
        waiters = {key_fut}
        if version_task is not None and not version_task.done():
            waiters.add(version_task)
        done, _ = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
        if version_task is not None and version_task in done:
            try:
                version_task.result()
            except Exception:
                pass
            _draw()          # 版本信息已到 — 页眉已更新
            continue
        try:
            key = key_fut.result()
        except (EOFError, KeyboardInterrupt, asyncio.CancelledError):
            raise KeyboardInterrupt from None
        key_fut = None

        total_rows = 2 + len(_MENU_OPTIONS)
        if key == "up":
            cursor = (cursor - 1) % total_rows
        elif key == "down":
            cursor = (cursor + 1) % total_rows
        elif key in ("left", "right"):
            if cursor == 0:            # IP 版本：切换协议族
                if v6_ok:
                    ipv = "ipv6" if ipv == "ipv4" else "ipv4"
            elif cursor == 1:          # 并发数：左右切换预设
                idx = CONCURRENCY_PRESETS.index(conc)
                step = 1 if key == "right" else -1
                conc = CONCURRENCY_PRESETS[(idx + step) % len(CONCURRENCY_PRESETS)]
            else:                      # 光标所在测试：复选框
                _toggle_test(_MENU_OPTIONS[cursor - 2][0])
        elif key == "enter":
            if not tests:
                console.print("[yellow]请至少选择一个测试[/yellow]")
                continue
            break
        elif key in ("esc", "q", "й"):   # 退出程序（干净退出，无 traceback）
            raise SystemExit(0)
        elif key in "0123456":            # 测试复选框
            _toggle_test(key)
        else:
            continue
        _draw()

    # 从屏幕擦除菜单：按 Enter 后不应留下一个"活"的菜单，
    # 让用户对着已开始的测试空按方向键
    try:
        if supports_vt():
            sys.stdout.write(f"\x1b[{menu_h[0]}A\r\x1b[0J")
            sys.stdout.flush()
        else:
            console.clear()
            header = _header_render()
            if header:
                console.print(header)
    except Exception:
        pass

    config.IP_VERSION = ipv
    config.MAX_CONCURRENT = conc
    chosen = "".join(sorted(tests))
    return chosen if chosen in valid else "123"


async def ask_test_selection(header_state: dict = None,
                             version_task=None) -> str:
    """选择测试，并切换 IP 版本（←→）与并发数（↑↓）。

    非终端（管道/CI）→ 原有的整行输入。交互模式下
    写入 config.IP_VERSION 与 config.MAX_CONCURRENT。
    """
    if sys.stdin is None or not sys.stdin.isatty():
        return await _ask_selection_line_based(header_state)
    return await _ask_selection_interactive(header_state, version_task)


def print_legend() -> None:
    console.print("\n[bold]状态图例说明：[/bold]\n")

    sections = [
        ("[bold cyan]— TLS / DPI —[/bold cyan]", [
            ("TLS DPI",     "DPI 中断或操纵 TLS：EOF、bad record、handshake abort"),
            ("TLS MITM",    "中间人攻击：证书被替换（Unknown CA、Cert expired、Hostname mismatch）"),
            ("NO CA BUNDLE","系统缺少用于验证的根证书（CA bundle）"),
            ("TLS BLOCK",   "TLS 版本或整个协议被封锁（protocol_version alert）"),
            ("TLS RST",     "针对 ClientHello 主动发送 TCP RST（重置 TLS 握手）"),
            ("TLS DROP",    "TLS 握手超时 — 数据包被静默丢弃（无 RST）"),
            ("UNKNOWN",     "未知错误（括号内为异常类型）"),
            ("NO TLS1.3",   "服务器不支持 TLS 1.3（旧服务器属正常现象）")
        ]),
        ("[bold cyan]— TCP / 连接 —[/bold cyan]", [
            ("TCP RST",     "连接被重置（来自 DPI 或服务器的 TCP RST 包）"),
            ("SYN DROP",    "TCP 连接超时 — SYN 已发送，无响应"),
            ("ABORT",       "连接已中断（ConnectionAborted / BrokenPipe）"),
            ("REFUSED",     "TCP 连接被拒绝（ECONNREFUSED）"),
            ("TIMEOUT",     "超时：SYN Drop、Read timeout 或 OS timeout"),
            ("NET UNREACH", "无到目标网络的路由（ICMP unreachable）"),
            ("HOST UNREACH","无到目标主机的路由"),
            ("OS ERR",      "其他 OS 错误（errno）"),
        ]),
        ("[bold cyan]— DNS —[/bold cyan]", [
            ("DNS FAIL",    "域名未能通过系统解析器解析"),
            ("DNS FAKE",    "域名 IP 与已知的运营商拦截页 IP 相同"),
            ("TIMEOUT",     "DNS 服务器未在规定时间内响应"),
            ("BLOCKED",     "DoH 服务器被运营商封锁（HTTP 未通过）"),
            ("NXDOMAIN",    "该服务器认为域名不存在"),
        ]),
        ("[bold cyan]— HTTP / 封锁 —[/bold cyan]", [
            ("BLOCKED",     "HTTP 451 — 因法律原因不可用"),
            ("ISP PAGE",    "解析出的 IP 是运营商拦截页（DNS 劫持）"),
            ("REDIR",       "[green]绿色[/green] — 重定向到同一域名/子域名（正常）  "
                            "[red]红色[/red] — 重定向到其他域名（可疑）"),
        ]),
        ("[bold cyan]— TCP 16-20KB 测试 —[/bold cyan]", [
            ("DETECTED",    "发送 14–36 KB 后连接中断"),
            ("OK",          "全部 10 次请求（至多 40 KB）均未中断"),
        ]),
        ("[bold cyan]— 其他 —[/bold cyan]", [
            ("OK",          "网站可用（200–4xx，无封锁迹象）"),
            ("UNKNOWN",     "未知错误（括号内为异常类型）"),
            ("READ TIMEOUT","服务器已接受请求，但响应未及时到达："
                            "DPI 中断/限速、丢包或服务器过载"),
            ("POOL TIMEOUT","套接字池已耗尽 — 请降低 MAX_CONCURRENT"),
        ]),
    ]

    for section_title, items in sections:
        console.print(f"  {section_title}")
        for term, desc in items:
            console.print(f"  [dim]  [cyan]{_pad_to_width(term, 14)}[/cyan] {desc}[/dim]")
        console.print()
