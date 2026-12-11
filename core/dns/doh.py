"""DoH（DNS over HTTPS）工具与辅助函数。"""

import re
import ssl
import httpx


def _doh_exc_status(exc: Exception) -> str:
    """
    DoH 探测异常的分类。
    BLOCKED — 主动干预：证书篡改/错误（MITM）
    或连接时重置连接（SNI 封锁）。
    ERROR  — 其他错误（HTTP 5xx、异常响应、协议错误）。
    """
    e = exc
    while e is not None:
        if isinstance(e, ssl.SSLError):
            return "BLOCKED"
        e = getattr(e, "__cause__", None) or getattr(e, "__context__", None)
    if isinstance(exc, httpx.ConnectError):
        return "BLOCKED"
    return "ERROR"


def _doh_url_with_port(url: str, port: int) -> str:
    """在 DoH 的 https:// URL 中插入/替换端口（非标准端口）。"""
    m = re.match(r"^(https?://)([^/]+)(/.*)?$", url)
    if not m:
        return url
    scheme, host, path = m.group(1), m.group(2), m.group(3) or ""
    if ":" in host:
        host = host.rsplit(":", 1)[0]
    return f"{scheme}{host}:{port}{path}"
