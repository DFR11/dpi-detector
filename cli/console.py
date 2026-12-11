"""应用程序的全局 rich 控制台。

在 POSIX（WSL、Linux）上，stdout 会被 CRLF 写入器包装：如果终端
仅使用 LF（OPOST 已禁用，或包装层未将 LF 转换为 CRLF），
所有行都会呈"阶梯状"向右偏移。重定向到文件/管道时
（isatty() = False），输出仍为 LF。
"""


import os
import sys

from rich.console import Console


def is_wine() -> bool:
    """检测进程是否运行在 Wine 下（PortProton、Linux/macOS 上的 Wine）。"""
    if os.name != "nt":
        return False
    try:
        import ctypes
        return hasattr(ctypes.windll.ntdll, "wine_get_version")
    except Exception:
        return False


def _enable_windows_vt() -> bool:
    """在 Windows 控制台中启用 ANSI/VT 处理（ENABLE_VIRTUAL_TERMINAL_PROCESSING）。

    在 Wine 下不启用，因为 Wine conhost 会报告 SetConsoleMode 成功，
    却不解码 VT 转义序列，从而破坏 Rich 的输出。
    若在真实 Windows 上成功启用 VT，则返回 True。
    """
    if os.name != "nt" or is_wine():
        return False
    import ctypes

    try:
        kernel32 = ctypes.windll.kernel32
        success = True
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                if not kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    success = False
            else:
                success = False
        return success
    except Exception:
        return False


_vt_enabled = _enable_windows_vt()


def supports_vt() -> bool:
    """当前控制台是否支持 ANSI/VT 光标转义序列。"""
    if is_wine():
        return False
    if os.name == "nt":
        return bool(_vt_enabled)
    return sys.stdout.isatty()


class _CRLFWriter:
    """向终端写入 CRLF 而非 LF；写入管道/文件时保持原样。"""

    def __init__(self, stream):
        self._stream = stream

    def write(self, s):
        if self._stream.isatty():
            return self._stream.write(s.replace("\n", "\r\n"))
        return self._stream.write(s)

    def flush(self):
        return self._stream.flush()

    def isatty(self):
        return self._stream.isatty()

    def fileno(self):
        return self._stream.fileno()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def install_crlf_stdout() -> None:
    """在启动 CLI 时为 sys.stdout 安装 CRLF 包装（而非在导入模块时）。"""
    if os.name != "nt" and not isinstance(sys.stdout, _CRLFWriter):
        sys.stdout = _CRLFWriter(sys.stdout)


if os.name == "nt":
    console = Console(record=True, legacy_windows=True) if is_wine() else Console(record=True)
else:
    console = Console(record=True, file=_CRLFWriter(sys.stdout))


def reset_record() -> None:
    """清空控制台录制缓冲区：导出内容（[S] / -o）仅包含
    本次运行的结果，不含菜单与辅助行。"""
    console._record_buffer.clear()
