"""Accurate local LAN adapter enumeration prioritizing physical Wi-Fi/Ethernet over VPN/virtual adapters."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from typing import Any, Dict, List

VIRTUAL_KEYWORDS = (
    "tun",
    "tap",
    "wintun",
    "vethernet",
    "wsl",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "docker",
    "openvpn",
    "wireguard",
    "zerotier",
    "tailscale",
    "bluetooth",
    "loopback",
    "utun",
)


def classify_adapter(name: str, ip: str) -> Dict[str, Any]:
    """Classify an IPv4 adapter and assign priority rank (lower is better for phone LAN access)."""
    lowered = name.lower()
    addr = ipaddress.ip_address(ip)

    is_virtual = any(kw in lowered for kw in VIRTUAL_KEYWORDS)
    is_wifi = any(kw in lowered for kw in ("wi-fi", "wifi", "wlan", "wireless"))
    is_eth = "ethernet" in lowered and not is_virtual

    # Rank: physical Wi-Fi (0) -> physical Ethernet (1) -> standard private non-virtual (2) -> virtual/TUN (5)
    if is_virtual:
        kind = "virtual"
        rank = 5
    elif is_wifi:
        kind = "wifi"
        rank = 0
    elif is_eth:
        kind = "ethernet"
        rank = 1
    elif addr.is_private:
        kind = "lan"
        rank = 2
    else:
        kind = "other"
        rank = 4

    return {"name": name.strip(), "ip": ip, "kind": kind, "rank": rank, "is_virtual": is_virtual}


def parse_windows_ipconfig(output: str) -> List[Dict[str, Any]]:
    """Parse Windows `ipconfig` output into prioritized IPv4 adapter entries."""
    adapters: List[Dict[str, Any]] = []
    current_name = ""

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        # Header lines have no leading spaces and end with ':'
        if not raw_line.startswith((" ", "\t")) and line.endswith(":"):
            current_name = line[:-1].strip()
            # Normalize e.g. "Wireless LAN adapter Wi-Fi 2" -> "Wi-Fi 2"
            for prefix in ("Wireless LAN adapter ", "Ethernet adapter ", "Unknown adapter "):
                if current_name.startswith(prefix):
                    current_name = current_name[len(prefix):]
                    break
            continue

        if "IPv4" in line and ":" in line:
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line.split(":", 1)[1])
            if match:
                ip = match.group(1)
                if ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                adapters.append(classify_adapter(current_name or "Adapter", ip))

    return adapters


def _socket_fallback_ips() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    seen = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in seen and not ip.startswith(("127.", "169.254.")):
                seen.add(ip)
                results.append(classify_adapter("Interface", ip))
    except OSError:
        pass
    return results


def get_lan_interfaces(preferred_ip: str = "") -> Dict[str, Any]:
    """Return all usable IPv4 interfaces and the best recommended IP for mobile LAN clients."""
    adapters: List[Dict[str, Any]] = []
    if platform.system().lower() == "windows":
        try:
            proc = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=3,
                encoding="utf-8",
                errors="ignore",
            )
            if proc.returncode == 0:
                adapters = parse_windows_ipconfig(proc.stdout)
        except Exception:
            adapters = []

    if not adapters:
        adapters = _socket_fallback_ips()

    # Deduplicate by IP while keeping lowest rank
    by_ip: Dict[str, Dict[str, Any]] = {}
    for item in adapters:
        existing = by_ip.get(item["ip"])
        if not existing or item["rank"] < existing["rank"]:
            by_ip[item["ip"]] = item

    ordered = sorted(by_ip.values(), key=lambda x: (x["rank"], x["name"]))
    valid_ips = {item["ip"] for item in ordered}

    if preferred_ip and preferred_ip in valid_ips:
        recommended = preferred_ip
    elif ordered:
        recommended = ordered[0]["ip"]
    else:
        recommended = "127.0.0.1"

    return {
        "recommended": recommended,
        "interfaces": ordered,
    }
