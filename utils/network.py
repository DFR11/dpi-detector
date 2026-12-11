import asyncio
import socket
import ipaddress
import logging
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)


def mask_proxy_url(url: Optional[str]) -> str:
    """掩码代理 URL 中的密码： socks5://user:pass@host:port -> socks5://user:***@host:port."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        if parts.password:
            user = parts.username or ""
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
            masked_netloc = f"{user}:***@{host}{port}"
            return urlunsplit((parts.scheme, masked_netloc, parts.path, parts.query, parts.fragment))
        return url
    except Exception:
        return url

def create_insecure_dpi_ssl_context(tls_version: Optional[str] = None):
    """创建 CERT_NONE 且 check_hostname=False 的 SSLContext，仅用于 DPI 探测
    （检测 TSPU/DPI 的 MITM/证书篡改，并分析 L4 封锁）。
    严禁用于传输凭据、API 或更新。
    """
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if tls_version == "TLSv1.2":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    elif tls_version == "TLSv1.3":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx

def _ip_family() -> int:
    """config.IP_VERSION == "ipv6" 时为 AF_INET6，否则为 AF_INET。"""
    from utils import config
    return socket.AF_INET6 if getattr(config, "IP_VERSION", "ipv4") == "ipv6" else socket.AF_INET


def ipv6_supported() -> bool:
    """系统配置了全球可路由 IPv6 (2000::/3) 时为 True。

    以前只检查 getaddrinfo(None, None, AF_INET6, AI_PASSIVE)——
    它返回 bind 通配符 ``::``（is_unspecified），而非接口地址，
    因此即使配置了 IPv6 也找不到全球地址。
    现在从主机名（接口的全部 IPv6）和操作系统为全球 IPv6 路由
    所选的源地址收集地址。
    """
    if not socket.has_ipv6:
        return False

    candidates = []
    # 1) 分配给主机的地址：解析主机名可列出全部 IPv6 地址，
    #    包括全球地址 2000::/3（AI_PASSIVE 做不到）。
    for host, flags in ((socket.gethostname(), 0),
                        (None, socket.AI_PASSIVE | socket.AI_ADDRCONFIG)):
        try:
            infos = socket.getaddrinfo(
                host, None, family=socket.AF_INET6, type=socket.SOCK_STREAM,
                flags=flags,
            )
        except OSError:
            continue
        for info in infos:
            candidates.append(info[4][0])

    # 2) 操作系统为全球 IPv6 路由选择的源地址。UDP connect()
    #    不发送数据包，只是让操作系统挑选本地地址。
    for addr in ("2001:4860:4860::8888", "2606:4700:4700::1111", "2620:fe::fe"):
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                s.connect((addr, 53))
                candidates.append(s.getsockname()[0])
            finally:
                s.close()
        except OSError:
            continue

    for raw in candidates:
        try:
            ip = ipaddress.ip_address(raw.split("%")[0])
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.is_global:
            return True
    return False


async def get_resolved_ip(domain: str, family: int = None) -> Optional[str]:
    """
    将域名解析为 IP 地址。失败时最多尝试 2 次。
    family：IPv4 用 socket.AF_INET，IPv6 用 socket.AF_INET6。
    family=None → 取自 config.IP_VERSION（"ipv4"/"ipv6"）。
    使用系统 DNS——若运营商篡改了系统解析器但未篡改直连 UDP/53，
    DNS 检测得到的 stub_ips 将与 resolved_ip 不一致。
    """
    if family is None:
        family = _ip_family()
    loop = asyncio.get_running_loop()
    for attempt in range(2):
        try:
            addrs = await loop.getaddrinfo(
                domain, 443, family=family, type=socket.SOCK_STREAM
            )
            if addrs:
                return addrs[0][4][0]
        except Exception as e:
            logger.debug("getaddrinfo failed for %s: %s", domain, e)
            if attempt == 0:
                await asyncio.sleep(0.2)
                continue
            break
    return None


def is_ip_literal(host: str) -> bool:
    """host 是 IPv4 或 IPv6 字面量时为 True。"""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def format_ip_for_url(ip: str) -> str:
    """URL 中的 IPv6 字面量：用方括号包裹（否则无法解析）。"""
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]"
    return ip


def get_fake_ip_type(ip_str: str) -> str:
    """
    返回：
    'fakeip' - (198.18.0.0/15)
    'isp'    - 运营商网络 (CGNAT)
    'local'  - 本地网络（LAN、localhost、全零）
    None     - 普通公网 IP
    """
    if not ip_str:
        return None
    try:
        ip = ipaddress.ip_address(ip_str)
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved:
                return "local"
            return None
        # 198.18.0.0/15 — Fake-IP
        if ip in ipaddress.ip_network('198.18.0.0/15'):
            return "fakeip"

        # 100.64.0.0/10 — Carrier-Grade NAT（运营商拦截页）
        if ip in ipaddress.ip_network('100.64.0.0/10'):
            return "isp"

        # 本地网络（10.x、192.168.x、172.16.x、Loopback、全零）
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
            return "local"

        return None
    except ValueError:
        return None

def is_local_or_relay_ip(ip_str: str) -> bool:
    """IP 为本地/私有、环回、fake-ip 或 CGNAT 网关/中继时为 True。"""
    if not ip_str:
        return False
    fake_type = get_fake_ip_type(ip_str)
    if fake_type in ("fakeip", "local", "isp"):
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved
    except ValueError:
        return False


from time import monotonic as _monotonic

from utils import config

_pin_cache: dict = {}
_PIN_CACHE_MAX = 256     # 默认最大条目数
_PIN_CACHE_TTL = 3600.0  # 默认 TTL（秒）


def clear_pin_cache() -> None:
    """清空主机固定（pinning）缓存（PROXY_URL 或 IP_VERSION 变更时）。"""
    _pin_cache.clear()


async def pin_host(url: str):
    """
    将 HTTP 检测绑定到所选地址族的 IP（config.IP_VERSION）：
    把 URL 中的主机替换为其 A/AAAA 记录，避免连接经系统
    getaddrinfo 跑到另一个地址族。
    返回 (url, host)：host 须作为请求 Host 头和 sni_hostname
    扩展传递——否则服务器与证书校验看到的将是 IP 而非名称。
    若设置了 PROXY_URL（由代理解析）、主机已是 IP 字面量或
    无记录，则返回 (url, None)，连接照旧。结果在会话期间缓存。
    """
    now = _monotonic()
    cached = _pin_cache.get(url)
    ttl = getattr(config, "PIN_CACHE_TTL", _PIN_CACHE_TTL)
    max_entries = getattr(config, "PIN_CACHE_MAX", _PIN_CACHE_MAX)
    if cached is not None and now - cached[0] < ttl:
        return cached[1]

    result = (url, None)
    should_cache = True
    try:
        from ipaddress import ip_address
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(url)
        host = parts.hostname
        if host and not getattr(config, "PROXY_URL", None):
            try:
                ip_address(host)  # 已是字面量，无需解析
            except ValueError:
                ip = await get_resolved_ip(host)
                if ip:
                    if ":" in ip and not ip.startswith("["):
                        ip = f"[{ip}]"
                    netloc = ip if parts.port is None else f"{ip}:{parts.port}"
                    new_url = urlunsplit(
                        (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
                    )
                    result = (new_url, host)
                else:
                    should_cache = False  # 不缓存 DNS 临时故障
    except Exception as e:
        logger.debug("pin_host failed for %s: %s", url, e)
        should_cache = False

    if should_cache:
        if len(_pin_cache) >= max_entries and _pin_cache:
            _pin_cache.pop(next(iter(_pin_cache)))
        _pin_cache[url] = (now, result)
    return result
