"""Emergency blackout protocol generators (DNSTT DNS Tunnel, Usque MASQUE, WARP-in-VLESS Chain)."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from aether_core.xray_config import build_xray_runtime_config


def build_dnstt_profile(
    domain: str = "tns.example.com",
    pubkey: str = "0000000000000000000000000000000000000000000000000000000000000000",
    resolver: str = "https://dns.google/dns-query",
    listen_port: int = 7000,
) -> Dict[str, Any]:
    """Generate a DNSTT (DNS Tunnel) emergency command and companion local SOCKS profile."""
    clean_domain = domain.strip() or "tns.example.com"
    clean_pub = pubkey.strip()
    clean_res = resolver.strip() or "https://dns.google/dns-query"

    if clean_res.startswith("https://"):
        cmd = f'dnstt-client -doh "{clean_res}" -pubkey {clean_pub} {clean_domain} 127.0.0.1:{listen_port}'
    else:
        cmd = f"dnstt-client -udp {clean_res}:53 -pubkey {clean_pub} {clean_domain} 127.0.0.1:{listen_port}"

    return {
        "protocol": "DNSTT (DNS Tunnel)",
        "command": cmd,
        "local_socks": f"socks5://127.0.0.1:{listen_port}",
        "notes": "مناسب شرایط قطعی شدید یا اینترنت ملی که پورت‌های TCP/443 و UDP مسدود هستند؛ تمام بسته‌ها از پورت ۵۳ یا DoH عبور می‌کنند.",
    }


def build_usque_profile(endpoint: str = "162.159.197.1:443", listen_port: int = 10822) -> Dict[str, Any]:
    """Generate a Cloudflare MASQUE (HTTP/3 Connect-IP via Usque) emergency profile."""
    clean_ep = endpoint.strip() or "162.159.197.1:443"
    return {
        "protocol": "Usque (Cloudflare MASQUE HTTP/3)",
        "register_cmd": "usque register",
        "connect_cmd": f"usque socks --connect-ip {clean_ep} --bind 127.0.0.1:{listen_port}",
        "local_socks": f"socks5://127.0.0.1:{listen_port}",
        "notes": "جایگزین مدرن WireGuard WARP بر بستر HTTP/3 MASQUE (مقاوم در برابر فیلترینگ پورت‌های UDP وایرگارد).",
    }


def build_chain_profile(
    warp: Optional[Dict[str, Any]],
    relay_node: Optional[Dict[str, Any]],
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a ready-to-export Xray 2-hop WARP-over-VLESS Chain Proxy JSON."""
    if not warp or not relay_node:
        return {
            "ready": False,
            "error": "برای ساخت زنجیره (Chain Proxy)، هم اکانت WARP و هم حداقل یک سرور فعال نیاز است.",
            "config_json": "",
        }
    cfg = build_xray_runtime_config(
        target_kind="chain",
        warp=warp,
        node=relay_node,
        settings=settings,
        chain_warp=True,
    )
    clean_cfg = {k: v for k, v in cfg.items() if v is not None}
    return {
        "ready": True,
        "protocol": "WARP-over-VLESS Chain Proxy",
        "relay_remark": relay_node.get("remark", relay_node.get("host")),
        "warp_endpoint": warp.get("endpoint"),
        "config_json": json.dumps(clean_cfg, indent=2, ensure_ascii=False),
    }
