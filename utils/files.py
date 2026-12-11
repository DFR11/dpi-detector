import sys
import json
from pathlib import Path
from typing import List, Any

from cli.console import console

def wait_and_exit(code: int = 1):
    is_interactive = sys.stdin.isatty() and "--batch" not in sys.argv
    if is_interactive:
        print("\n按任意键退出...")
        try:
            import msvcrt
            msvcrt.getch()
        except (ImportError, OSError):
            try:
                input()
            except (EOFError, OSError):
                pass
    sys.exit(code)

def get_base_dir() -> Path:
    """返回启动目录路径（.exe 所在目录或项目根目录）。"""
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).parent
    # __file__ 位于 utils/files.py，向上两级即为根目录
    return Path(__file__).resolve().parent.parent

def get_resource_path(relative_path: str) -> Path:
    """先在外部查找文件，再到 PyInstaller 内部打包目录中查找。"""
    base_dir = get_base_dir()
    external_path = base_dir / relative_path

    if external_path.exists():
        return external_path

    # 若由 PyInstaller 启动，检查临时目录 _MEIPASS
    if hasattr(sys, '_MEIPASS'):
        bundled_path = Path(sys._MEIPASS) / relative_path
        if bundled_path.exists():
            return bundled_path

    return external_path

def load_domains(filepath: str = "domains.txt", raise_on_error: bool = False) -> List[str]:
    """从文件加载域名列表。"""
    path = get_resource_path(filepath)

    if not path.exists():
        if raise_on_error:
            raise FileNotFoundError(f"未找到文件 {filepath}：{path}")
        console.print("[bold red]严重错误：未找到文件！[/bold red]")
        console.print(f"[red]路径：{path}[/red]")
        console.print(f"[yellow]请将 {filepath} 放在程序同目录下。[/yellow]")
        wait_and_exit()

    try:
        with open(path, 'r', encoding='utf-8') as f:
            return [
                line.strip() for line in f
                if line.strip() and not line.startswith('#')
            ]
    except Exception as e:
        if raise_on_error:
            raise
        console.print(f"[bold red]读取文件 {filepath} 出错：{e}[/bold red]")
        wait_and_exit()
def load_tcp_targets(filepath: str = "tcp16.json", raise_on_error: bool = False) -> List[Any]:
    """加载 TCP 检测目标 JSON。"""
    path = get_resource_path(filepath)

    if not path.exists():
        if raise_on_error:
            raise FileNotFoundError(f"未找到文件 {filepath}：{path}")
        console.print("[bold red]严重错误：未找到文件！[/bold red]")
        console.print(f"[red]路径：{path}[/red]")
        wait_and_exit()

    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError(f"应为 JSON 列表，实际得到 {type(data).__name__}")
        return [item for item in data if isinstance(item, dict) and "ip" in item]
    except json.JSONDecodeError as e:
        if raise_on_error:
            raise
        console.print(f"[bold red]错误：{filepath} 中的 JSON 无效！[/bold red]")
        console.print(f"[red]{e}[/red]")
        wait_and_exit()
    except Exception as e:
        if raise_on_error:
            raise
        console.print(f"[bold red]读取 {filepath} 出错：{e}[/bold red]")
        wait_and_exit()
def load_whitelist_sni(filepath: str = "whitelist_sni.txt") -> list:
    """从文件加载白名单 SNI 列表。"""
    path = get_resource_path(filepath)

    if not path.exists():
        console.print(f"[yellow]未找到文件 {filepath}，检测 4 不可用。[/yellow]")
        return []

    try:
        with open(path, 'r', encoding='utf-8') as f:
            return [
                line.strip() for line in f
                if line.strip() and not line.strip().startswith('#')
            ]
    except Exception as e:
        console.print(f"[yellow]读取 {filepath} 出错：{e}[/yellow]")
        return []
