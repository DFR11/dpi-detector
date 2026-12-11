"""本地诊断：系统 DNS 解析器与正在运行的 DPI 绕过工具。"""

import os
import re
import subprocess
import sys
from typing import Dict, List
import glob


_TCPIP_BASE  = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
_TCPIP6_BASE = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces"
_NET_CLASS   = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"

def _live_adapter_guids() -> set:
    """实际存在的适配器 GUID（注册表 Control\\Network），小写。"""
    guids = set()
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NET_CLASS) as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                guids.add(winreg.EnumKey(key, i).lower())
    except OSError:
        pass
    return guids


def _adapter_names() -> Dict[str, str]:
    """GUID（小写）-> Connection\\Name 中的适配器名称。"""
    names = {}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NET_CLASS) as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                guid = winreg.EnumKey(key, i)
                try:
                    with winreg.OpenKey(key, guid + r"\Connection") as ck:
                        names[guid.lower()] = winreg.QueryValueEx(ck, "Name")[0]
                except OSError:
                    pass
    except OSError:
        pass
    return names


def _windows_build() -> int:
    """通过 RtlGetVersion 获取真实 Windows 内部版本号（不受清单伪装影响）。"""
    try:
        import ctypes
        from ctypes import wintypes

        class OSVERSIONINFOEXW(ctypes.Structure):
            _fields_ = [
                ("dwOSVersionInfoSize", wintypes.DWORD),
                ("dwMajorVersion", wintypes.DWORD),
                ("dwMinorVersion", wintypes.DWORD),
                ("dwBuildNumber", wintypes.DWORD),
                ("dwPlatformId", wintypes.DWORD),
                ("szCSDVersion", wintypes.WCHAR * 128),
                ("wServicePackMajor", wintypes.WORD),
                ("wServicePackMinor", wintypes.WORD),
                ("wSuiteMask", wintypes.WORD),
                ("wProductType", wintypes.BYTE),
                ("wReserved", wintypes.BYTE),
            ]

        info = OSVERSIONINFOEXW()
        info.dwOSVersionInfoSize = ctypes.sizeof(OSVERSIONINFOEXW)
        if ctypes.windll.ntdll.RtlGetVersion(ctypes.byref(info)) == 0:
            return int(info.dwBuildNumber)
    except Exception:
        pass
    return int(sys.getwindowsversion().build)


def _windows_doh() -> Dict[str, str]:
    """Windows DoH 配置：{服务器: URL 模板}，仅含已启用 DoH 的服务器。
    来源为 Dnscache\\InterfaceSpecificParameters\\{GUID}\\DohInterfaceSettings\\
    Doh\\<IPv4> / Doh6\\<IPv6>（DohFlags：位 0 = 自动模板，位 1 = 自定义
    模板；DohTemplate 是 Windows 为已知解析器自行填入的 URL）。
    DohFlags & 0x0003 时表示 DoH 已启用。
    操作系统限制：Windows 7/8/10（内部版本 < 20348）没有系统级 DoH；
    组策略 DoHPolicy=1 (Prohibit) 会强制禁用 DoH。"""
    if _windows_build() < 20348:   # Win7/8/10：不存在系统级 DoH
        return {}
    doh = {}
    try:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient") as k:
                if winreg.QueryValueEx(k, "DoHPolicy")[0] == 1:   # Prohibit
                    return {}
        except OSError:
            pass
        base = r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                guid = winreg.EnumKey(key, i)
                for folder in ("Doh", "Doh6"):
                    p = base + "\\" + guid + "\\DohInterfaceSettings\\" + folder
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p) as dk:
                            for j in range(winreg.QueryInfoKey(dk)[0]):
                                ip = winreg.EnumKey(dk, j)
                                try:
                                    with winreg.OpenKey(dk, ip) as ik:
                                        flags = int(winreg.QueryValueEx(ik, "DohFlags")[0])
                                        if flags & 0x0003:
                                            try:
                                                tmpl = winreg.QueryValueEx(ik, "DohTemplate")[0]
                                            except OSError:
                                                tmpl = ""
                                            doh[ip] = tmpl or "doh"
                                except OSError:
                                    continue
                    except OSError:
                        continue
    except OSError:
        pass
    return doh


def _read_dns_entries(guid: str) -> List[tuple]:
    """指定接口的 DNS：[(服务器, 'static'|'dhcp')]。"""
    entries: List[tuple] = []
    try:
        import winreg
        for base in (_TCPIP_BASE, _TCPIP6_BASE):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + guid) as k:
                    for val, src in (("NameServer", "static"), ("DhcpNameServer", "dhcp"),
                                     ("Dhcpv6DNSServers", "dhcp"), ("ProfileNameServer", "dhcp")):
                        try:
                            raw = winreg.QueryValueEx(k, val)[0]
                        except OSError:
                            continue
                        cand: List[str] = []
                        if isinstance(raw, (bytes, bytearray)):
                            import ipaddress
                            for i in range(0, len(raw) - len(raw) % 16, 16):
                                chunk = bytes(raw[i:i + 16])
                                try:
                                    cand.append(str(ipaddress.IPv6Address(chunk)))
                                except Exception:
                                    pass
                        elif isinstance(raw, (list, tuple)):
                            for item in raw:
                                for s in re.split(r"[,\s]+", str(item)):
                                    if s.strip():
                                        cand.append(s.strip())
                        elif isinstance(raw, str):
                            for s in re.split(r"[,\s]+", raw):
                                if s.strip():
                                    cand.append(s.strip())

                        for s in cand:
                            if s and not any(s == e[0] for e in entries):
                                entries.append((s, src))
            except OSError:
                continue
    except OSError:
        pass
    return entries

def _windows_version_name(build: int) -> str:
    """按内部版本号给出 Windows 名称（用于操作系统行）。"""
    if build >= 22000:
        return "Windows 11"
    if build >= 20348:
        return "Windows Server 2022"
    if build >= 10240:
        return "Windows 10"
    if build >= 9600:
        return "Windows 8.1"
    if build >= 9200:
        return "Windows 8"
    return "Windows 7"


def _wsl_config_path() -> str:
    """Windows 一侧 .wslconfig 的路径。USERPROFILE 不会传入 WSL，
    因此依次尝试：环境变量 → /mnt/c/Users/*/.wslconfig → cmd.exe %USERPROFILE%。"""
    home = os.environ.get("USERPROFILE", "")
    if not home:
        try:
            out = subprocess.run(["cmd.exe", "/c", "echo %USERPROFILE%"],
                                 capture_output=True, timeout=10, check=False).stdout.decode(errors="replace")
            home = out.strip().splitlines()[-1].strip() if out.strip() else ""
        except Exception:
            home = ""
    if home:
        m = re.match(r"^([A-Za-z]):\\(.*)$", home)   # C:\Users\runni -> /mnt/c/Users/runni
        if m:
            return "/mnt/%s/%s/.wslconfig" % (m.group(1).lower(), m.group(2).replace("\\", "/"))
    try:
        for p in glob.glob("/mnt/c/Users/*/.wslconfig"):
            return p
    except Exception:
        pass
    return ""


def _wsl_net_mode() -> str:
    """从 .wslconfig（Windows 一侧）读取 WSL 网络模式。
    如 "mirrored + dnsTunneling" / "nat" / "nat + dnsTunneling" 等。
    为空表示未找到 .wslconfig 或无法读取（不显示该行）。"""
    cfg = _wsl_config_path()
    if not cfg:
        return ""
    try:
        with open(cfg, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return ""
    in_wsl2, mode, tunnel = False, "nat", False
    for line in text.splitlines():
        s = line.strip()
        if s.lower() == "[wsl2]":
            in_wsl2 = True
            continue
        if in_wsl2 and s.startswith("["):
            in_wsl2 = False
        if not in_wsl2 or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip().lower(), v.strip().lower()
        if k == "networkingmode":
            mode = v
        elif k == "dnstunneling":
            tunnel = v in ("true", "1", "yes")
    parts = [mode]
    if tunnel:
        parts.append("dnsTunneling")
    return " + ".join(parts)


def _default_route() -> tuple:
    """从 route print 取默认路由（跃点数最低）：(gateway, iface_ip)，没有则为 ('', '')。"""
    try:
        out = subprocess.run(["route", "print", "0.0.0.0"],
                             capture_output=True, timeout=5, check=False).stdout.decode(errors="replace")
    except Exception:
        return "", ""
    # 截断永久路由段：英文/俄文/中文 Windows 的 route print 标题
    cuts = [i for i in (out.find("Persistent Routes"),
                        out.find("Постоянные маршруты"),
                        out.find("永久路由")) if i != -1]
    if cuts:
        out = out[:min(cuts)]
    best = None
    for line in out.splitlines():
        m = re.match(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)\s+(\d+)\s*$", line)
        if m:
            metric = int(m.group(3))
            if best is None or metric < best[2]:
                best = (m.group(1), m.group(2), metric)
    return (best[0], best[1]) if best else ("", "")


def _netsh_sections() -> List[dict]:
    """解析 'netsh interface ipv4 show config'：[{name, has_gw, gw, metric}]。"""
    try:
        out = subprocess.run(["netsh", "interface", "ipv4", "show", "config"],
                             capture_output=True, timeout=5, check=False).stdout
        # 控制台为 OEM 编码：俄文 Windows 为 cp866，中文 Windows 为 cp936 (GBK)。
        # 按已知 netsh 关键词打分选解码，避免把一种语言的字节误解成另一种。
        text, best_score = "", -1
        for enc in ("utf-8", "cp936", "cp866"):
            cand = out.decode(enc, errors="replace")
            score = sum(cand.count(k) for k in
                        ("gateway", "metric", "шлюз", "метрик", "网关", "跃点数"))
            if "\ufffd" in cand:
                score -= 1
            if score > best_score:
                text, best_score = cand, score
    except Exception:
        return []
    sections, cur = [], None
    for line in text.splitlines():
        # 段标题：英/俄文以引号内适配器名结尾，中文为 接口 "名称" 的配置
        m = re.match(r'^\s*[^:]*?"([^"]+)"\s*$', line) or \
            re.match(r'^\s*接口\s*"([^"]+)"', line)
        if m:
            if cur:
                sections.append(cur)
            cur = {"name": m.group(1), "has_gw": False, "gw": "", "metric": 0}
            continue
        if cur is None:
            continue
        gm = re.search(r"(?i)(?:default\s+)?(?:gateway|шлюз|默认网关|网关)(?!\s*metric)(?!跃点数)[^:：]*[:：]\s*(\d+\.\d+\.\d+\.\d+)", line)
        if gm:
            cur["has_gw"], cur["gw"] = True, gm.group(1)
        mt = re.search(r"(?i)(?:metric|метрик\w*|跃点数)[^:：]*[:：]\s*(\d+)", line)
        if mt:
            cur["metric"] += int(mt.group(1))
    if cur:
        sections.append(cur)
    return sections


def _active_adapter_guid(live: set, gw: str = "", iface_ip: str = "") -> str:
    """活动适配器的 GUID（默认路由的所属者）。
    先按路由网关/IP 在注册表中匹配；若失败（VPN 适配器不向
    Tcpip\\Parameters\\Interfaces 写入 IP/网关），则用 netsh：
    在带网关的段中取跃点数最低者。'' 表示未找到。"""
    if not gw and not iface_ip:
        gw, iface_ip = _default_route()
    g = _adapter_for_route(gw, iface_ip, live) if (gw or iface_ip) else ""
    if g:
        return g
    names = _adapter_names()
    by_name = {v: k for k, v in names.items()}
    best = None
    for s in _netsh_sections():
        if not s.get("has_gw"):
            continue
        guid = by_name.get(s["name"])
        if guid and guid not in live:
            continue
        key = (s.get("metric", 0), 0 if s.get("gw") == gw else 1)
        if best is None or key < best[0]:
            best = (key, guid)
    return best[1] if best and best[1] else ""


def _adapter_for_route(gw: str, iface_ip: str, live: set) -> str:
    """默认路由所属的存活适配器 GUID。
    先按网关（DhcpDefaultGateway/DefaultGateway），再按路由接口 IP
    （DhcpIPAddress/IPAddress）。'' 表示未找到。"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _TCPIP_BASE) as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                sub = winreg.EnumKey(key, i).lower()
                if sub not in live:
                    continue
                try:
                    with winreg.OpenKey(key, sub) as k:
                        if gw:
                            for val in ("DhcpDefaultGateway", "DefaultGateway"):
                                try:
                                    raw = winreg.QueryValueEx(k, val)[0]
                                except OSError:
                                    continue
                                if isinstance(raw, str):
                                    raw = [raw]
                                for entry in raw:
                                    if str(entry).split(",")[0].strip() == gw:
                                        return sub
                        if iface_ip:
                            for val in ("DhcpIPAddress", "IPAddress"):
                                try:
                                    raw = winreg.QueryValueEx(k, val)[0]
                                except OSError:
                                    continue
                                if isinstance(raw, str):
                                    raw = [raw]
                                for entry in raw:
                                    if str(entry).split(",")[0].strip() == iface_ip:
                                        return sub
                except OSError:
                    continue
    except OSError:
        pass
    return ""


def get_system_dns() -> dict:
    """
    系统解析器的 DNS。

    返回 dict：
      active:       [(服务器, 'static'|'dhcp')] —— 活动接口
                    （默认路由所属者）的 DNS；
      active_name:  活动适配器名称（None 表示未确定）；
      other_static: [(服务器, 适配器名称)] —— 其他存活适配器手动
                    设置的 DNS（切换网络后会变为活动）；
      fallback:     活动接口未确定时为 True，此时 active 包含
                    所有存活适配器 DNS 的并集（与以前相同）。

    已删除适配器的孤立注册表键会被跳过。
    POSIX：/etc/resolv.conf 全部放入 active（fallback=True）。
    """
    res = {"active": [], "active_name": None, "other_static": [],
           "fallback": False, "doh": {}}

    if sys.platform != "win32":
        # WSL：resolv.conf 为自动生成；10.255.255.254 是 WSL→Windows 的 DNS 代理
        # （不是公共 DNS）。WSL/普通 Linux 中的其他地址照常处理。
        is_wsl = False
        try:
            with open("/proc/sys/kernel/osrelease", "r", encoding="utf-8") as f:
                is_wsl = "microsoft" in f.read().lower()
        except OSError:
            pass
        if is_wsl:
            res["wsl_net"] = _wsl_net_mode()
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver" and not any(parts[1] == e[0] for e in res["active"]):
                        src = "wsl" if (is_wsl and parts[1] == "10.255.255.254") else "static"
                        res["active"].append((parts[1], src))
        except OSError:
            pass
        res["fallback"] = True
        return res

    build = _windows_build()
    if build:
        res["os"] = f"{_windows_version_name(build)} ({build})"

    res["doh"] = _windows_doh()
    live = _live_adapter_guids()
    if not live:
        return res

    gw, iface_ip = _default_route()
    res["gateway"] = gw
    names = _adapter_names()
    active_guid = _active_adapter_guid(live, gw, iface_ip)

    if active_guid:
        res["active"] = _read_dns_entries(active_guid)
        res["active_name"] = names.get(active_guid)
        res["active_ip"] = iface_ip
        if res["active"]:
            shown = {ip for ip, _ in res["active"]}
            for g in sorted(live):
                if g == active_guid:
                    continue
                for ip, _src in _read_dns_entries(g):
                    if ip not in shown:
                        res["other_static"].append((ip, names.get(g) or "{" + g[:8] + "}"))
                        shown.add(ip)
            return res
        # 活动接口没有 DNS 设置——下面走回退逻辑

    res["fallback"] = True
    for g in sorted(live):
        for ip, src in _read_dns_entries(g):
            if not any(ip == e[0] for e in res["active"]):
                res["active"].append((ip, src))
    return res


from utils.bypass_detector import (
    _DEFAULT_BYPASS_TOOLS,
    _get_bypass_tools,
    _BYPASS_TOOLS,
    detect_bypass_tools,
)

__all__ = [
    "_BYPASS_TOOLS",
    "_DEFAULT_BYPASS_TOOLS",
    "_get_bypass_tools",
    "detect_bypass_tools",
    "get_system_dns",
]
