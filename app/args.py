"""命令行参数处理、依赖检测与日志记录。"""

import sys
import argparse
import logging

from utils import config
from cli.console import console
from cli.ui import restore_terminal


class _ZhArgumentParser(argparse.ArgumentParser):
    """argparse 自带文案（usage/options/error）汉化。"""

    def format_help(self) -> str:
        text = super().format_help()
        return (text.replace("usage:", "用法：", 1)
                    .replace("options:", "选项：", 1)
                    .replace("optional arguments:", "选项：", 1))

    def format_usage(self) -> str:
        return super().format_usage().replace("usage:", "用法：", 1)

    def error(self, message: str) -> None:
        import re
        message = re.sub(r"argument (.+?): invalid int value: (.+)",
                         r"参数 \1 的值无效：\2 不是整数", message)
        message = re.sub(r"argument (.+?): expected one argument",
                         r"参数 \1 需要一个值", message)
        message = re.sub(r"unrecognized arguments: (.+)",
                         r"无法识别的参数：\1", message)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: 错误：{message}\n")


def parse_arguments() -> argparse.Namespace:
    """解析命令行参数。"""
    parser = _ZhArgumentParser(
        description="DPI Detector — 流量封锁分析工具",
        formatter_class=argparse.RawTextHelpFormatter,
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="help", help="显示此帮助信息并退出")
    parser.add_argument("-t", "--tests",       type=str, help="要运行的测试列表（例如：123 或 24）。跳过启动菜单。")
    parser.add_argument("-p", "--proxy",       type=str, help="代理 URL（例如：socks5://127.0.0.1:1080）(PROXY_URL)")
    parser.add_argument("-c", "--concurrency", type=int, help="最大并发请求数 (MAX_CONCURRENT)")
    parser.add_argument("-d", "--domain",      type=str, action="append", help="检测指定域名，忽略 domains.txt。\n可多次指定：-d vk.com -d ya.ru")
    parser.add_argument("-o", "--output",      type=str, help="报告自动保存路径（例如：report.txt）。")
    parser.add_argument("--batch",             action="store_true", help="禁用暂停与提问")
    parser.add_argument("-v", "--verbose",     action="store_true", help="启用详细调试输出（DEBUG 日志）")
    args = parser.parse_args()
    if args.concurrency is not None and args.concurrency < 1:
        parser.error("参数 --concurrency 必须是 >= 1 的整数。")
    if args.tests:
        valid_chars = set("0123456")
        if not all(c in valid_chars for c in args.tests):
            parser.error(f"--tests 的值无效：'{args.tests}'。仅允许数字 0-6。")
    return args


def setup_logging(verbose: bool = False) -> None:
    """日志配置：使用 -v/--verbose 或 config.DEBUG 时为 DEBUG，否则为 WARNING。"""
    level = logging.DEBUG if (verbose or getattr(config, "DEBUG", False)) else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def fast_exit_handler(sig=None, frame=None):
    console.print("\n[bold red]已被用户中断。[/bold red]")
    restore_terminal()
    sys.exit(0)


def check_dependencies(github_repo: str = "Runnin4ik/dpi-detector") -> None:
    """检测所有运行时依赖是否齐全。"""
    required = [
        ("h2", "h2 — DoH 所需的 HTTP/2 (pip install httpx[http2])"),
        ("socksio", "socksio — SOCKS 代理 (pip install httpx[socks])"),
        ("hpack", "hpack — HTTP/2（随 h2 一同安装）"),
        ("yaml", "PyYAML (pip install pyyaml)"),
        ("rich", "rich (pip install rich)"),
    ]
    missing = []
    for mod, hint in required:
        try:
            __import__(mod)
        except ImportError:
            missing.append(hint)
    if missing:
        console.print("[bold red]构建不完整 — 缺少以下模块：[/bold red]")
        for hint in missing:
            console.print(f"  [red]×[/red] {hint}")
        console.print("\n[bold yellow]请下载官方发布版：[/bold yellow] "
                      f"[cyan]https://github.com/{github_repo}/releases[/cyan]")
        try:
            input("按 Enter 退出...")
        except EOFError:
            pass
        sys.exit(1)
