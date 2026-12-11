"""应用程序页眉、横幅显示与更新检测。"""

from typing import Optional, Tuple
import asyncio
import httpx
from rich.panel import Panel
from rich import box

from cli.ui import BOX_W
from utils import config
from utils.version import is_newer

CURRENT_VERSION = "4.2.4"
GITHUB_REPO     = "Runnin4ik/dpi-detector"


def render_banner(badge: str = "正在检测更新...") -> Tuple[Panel, int]:
    """横幅：带 Rich Markup 样式的 Panel（标题、作者、GitHub、群组、更新）。"""
    if badge == "✓ 已是最新版本":
        badge_colored = "[#5af78e]✓ 已是最新版本[/#5af78e]"
    elif badge.startswith("↑"):
        badge_colored = f"[yellow]{badge}[/yellow]"
    elif badge.startswith("×"):
        badge_colored = f"[dim]{badge}[/dim]"
    else:
        badge_colored = f"[dim]{badge}[/dim]"

    row1 = "  [dim]作者：[/dim] [rgb(214,180,255)]Runni[/rgb(214,180,255)] [cyan]•[/cyan] [dim]GitHub:[/dim] Runnin4ik/dpi-detector"
    row2 = f"  [dim]群组：[/dim] t.me/DPI_detector [cyan]•[/cyan] {badge_colored}"
    panel = Panel(
        f"{row1}\n{row2}",
        title=f"DPI Detector v{CURRENT_VERSION}",
        title_align="left",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(0, 1),
        width=BOX_W,
    )
    return panel, 4


def version_badge(latest: Optional[dict]) -> str:
    """横幅上的更新状态徽标。"""
    if not latest:
        return "× 无法检测更新"
    version = latest.get("version") or ""
    if version and is_newer(version, CURRENT_VERSION):
        return f"↑ 有新版本可用 {version}"
    return "✓ 已是最新版本"


def header_render(header: dict):
    """页眉：横幅（含更新状态）。"""
    return header.get("banner")


def header_height(header: dict) -> int:
    return header.get("banner_lines", 0)


async def fetch_latest_version() -> Optional[dict]:
    """最新发布版：{'tag': 'v4.0.X', 'version': '4.0.X'}，或 None。"""
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    proxy_url = getattr(config, "PROXY_URL", None)
    try:
        async with httpx.AsyncClient(timeout=3.0, proxy=proxy_url, trust_env=False) as client:
            resp = await client.get(url, headers={"Accept": "application/vnd.github+json"})
            if resp.status_code == 200:
                data = resp.json()
                tag = data.get("tag_name", "")
                if not tag:
                    return None
                return {
                    "tag": tag,
                    "version": tag.lstrip("v"),
                }
    except Exception:
        pass
    return None


def init_header_state() -> Tuple[dict, asyncio.Task]:
    """创建页眉初始状态与后台版本更新任务。"""
    banner, banner_lines = render_banner()
    header = {
        "banner": banner,
        "banner_lines": banner_lines,
        "latest": None,
        "current": CURRENT_VERSION,
    }
    version_task = asyncio.create_task(fetch_latest_version())

    async def _update_banner_badge() -> None:
        try:
            latest = await asyncio.wait_for(asyncio.shield(version_task), timeout=4.0)
        except Exception:
            latest = None
        header["latest"] = latest
        b, b_lines = render_banner(version_badge(latest))
        header["banner"], header["banner_lines"] = b, b_lines

    ver_task = asyncio.create_task(_update_banner_badge())
    return header, ver_task
