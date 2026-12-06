"""Unified Xray-core 26+ JSON config builder for Desktop tunnel, Batch 204 prober, and WARP-in-VLESS chaining."""

from __future__ import annotations

import os
import shutil
import urllib.parse
from typing import Any, Dict, List, Optional


def find_core_binaries(custom_xray_path: str = "") -> Dict[str, Optional[str]]:
    """Discover xray.exe and sing-box.exe on disk without bundling large binaries in Git."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    user_home = os.path.expanduser("~")

    xray_candidates = [
        custom_xray_path.strip(),
        os.path.join(base_dir, "bin", "xray.exe"),
        os.path.join(base_dir, "bin", "xray"),
        os.path.join(user_home, "Desktop", "007", "1", "v2rayN-windows-64", "bin", "Xray", "xray.exe"),
        shutil.which("xray") or "",
        shutil.which("xray.exe") or "",
    ]
    singbox_candidates = [
        os.path.join(base_dir, "bin", "sing-box.exe"),
        os.path.join(base_dir, "bin", "sing-box"),
        os.path.join(user_home, "Desktop", "007", "1", "v2rayN-windows-64", "bin", "sing_box", "sing-box.exe"),
        shutil.which("sing-box") or "",
        shutil.which("sing-box.exe") or "",
    ]

    xray_path = next((p for p in xray_candidates if p and os.path.isfile(p)), None)
    singbox_path = next((p for p in singbox_candidates if p and os.path.isfile(p)), None)
    return {"xray": xray_path, "sing_box": singbox_path}


def _build_stream_settings(
    node: Dict[str, Any],
    clean_cdn_ip: str = "",
    dialer_proxy: Optional[str] = None,
) -> Dict[str, Any]:
    net_type = node.get("network", "tcp")
    security = node.get("security", "none")
    host = node.get("host", "")
    sni = node.get("sni") or host
    host_hdr = node.get("host_header") or sni
    path = node.get("path", "/") or "/"
    fp = node.get("fp") or "chrome"

    stream: Dict[str, Any] = {
        "network": net_type if net_type in ("tcp", "raw", "ws", "grpc", "xhttp", "httpupgrade", "splithttp") else "tcp",
        "security": security if security in ("none", "tls", "reality") else "none",
    }

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": sni,
            "fingerprint": fp,
            "allowInsecure": False,
        }
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": sni,
            "fingerprint": fp,
            "publicKey": node.get("pbk", ""),
            "shortId": node.get("sid", ""),
            "spiderX": node.get("query_params", {}).get("spx", "/"),
        }

    if net_type == "ws":
        stream["wsSettings"] = {
            "path": path,
            "host": host_hdr,
        }
    elif net_type in ("xhttp", "splithttp"):
        stream["xhttpSettings"] = {
            "path": path,
            "host": host_hdr,
            "mode": node.get("query_params", {}).get("mode", "auto"),
        }
    elif net_type == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": path,
            "host": host_hdr,
        }
    elif net_type == "grpc":
        stream["grpcSettings"] = {
            "serviceName": node.get("query_params", {}).get("serviceName", path.lstrip("/")),
            "multiMode": node.get("query_params", {}).get("mode", "") == "multi",
        }

    if dialer_proxy:
        stream["sockopt"] = {"dialerProxy": dialer_proxy}
    elif clean_cdn_ip and security == "tls" and net_type in ("ws", "xhttp", "grpc", "httpupgrade"):
        # Clean IP override happens on address; dialerProxy handles fragment if enabled
        pass

    return stream


def node_to_xray_outbound(
    node: Dict[str, Any],
    tag: str = "proxy",
    clean_cdn_ip: str = "",
    dialer_proxy: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Convert a parsed proxy node dict into an Xray-core 26 outbound dictionary."""
    proto = node.get("protocol", "")
    host = node.get("host", "")
    port = int(node.get("port", 443))
    net_type = node.get("network", "tcp")
    security = node.get("security", "none")

    effective_host = host
    if clean_cdn_ip and security == "tls" and net_type in ("ws", "xhttp", "grpc", "httpupgrade"):
        effective_host = clean_cdn_ip

    if proto == "vless":
        uuid_val = node.get("uuid", "").strip()
        if len(uuid_val) < 8:
            return None
        # Xray 26+ forbids unencrypted VLESS (`security=none`) on public addresses
        enc = node.get("query_params", {}).get("encryption", "none")
        if security == "none" and enc == "none":
            return None
        if security == "reality" and len(node.get("pbk", "")) < 20:
            return None
        user: Dict[str, Any] = {"id": uuid_val, "encryption": enc or "none"}
        if node.get("flow"):
            user["flow"] = node["flow"]
        return {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": effective_host, "port": port, "users": [user]}]},
            "streamSettings": _build_stream_settings(node, clean_cdn_ip=clean_cdn_ip, dialer_proxy=dialer_proxy),
        }

    if proto == "vmess":
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": effective_host,
                        "port": port,
                        "users": [
                            {
                                "id": node.get("uuid", ""),
                                "alterId": int(node.get("alter_id", 0)),
                                "security": "auto",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": _build_stream_settings(node, clean_cdn_ip=clean_cdn_ip, dialer_proxy=dialer_proxy),
        }

    if proto == "trojan":
        return {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{"address": effective_host, "port": port, "password": node.get("uuid", "")}]
            },
            "streamSettings": _build_stream_settings(node, clean_cdn_ip=clean_cdn_ip, dialer_proxy=dialer_proxy),
        }

    if proto == "ss":
        return {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": host,
                        "port": port,
                        "method": node.get("method", "aes-256-gcm"),
                        "password": node.get("password", ""),
                    }
                ]
            },
            "streamSettings": {"sockopt": {"dialerProxy": dialer_proxy}} if dialer_proxy else {},
        }

    if proto == "wireguard":
        qp = node.get("query_params", {})
        addrs = [a.strip() for a in qp.get("address", "172.16.0.2/32").split(",") if a.strip()]
        reserved_vals = [int(x) for x in qp.get("reserved", "0,0,0").split(",") if x.strip().isdigit()][:3]
        settings: Dict[str, Any] = {
            "secretKey": node.get("uuid", ""),
            "address": addrs or ["172.16.0.2/32"],
            "peers": [{"publicKey": qp.get("publickey", ""), "endpoint": f"{host}:{port}", "keepAlive": 25}],
            "mtu": int(qp.get("mtu", "1280") or 1280),
        }
        if reserved_vals:
            settings["reserved"] = reserved_vals
        out: Dict[str, Any] = {"tag": tag, "protocol": "wireguard", "settings": settings}
        if dialer_proxy:
            out["streamSettings"] = {"sockopt": {"dialerProxy": dialer_proxy}}
        return out

    return None


def warp_to_xray_outbound(
    warp: Dict[str, Any],
    tag: str = "proxy",
    noise_enabled: bool = True,
    dialer_proxy: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an Xray-core 26 WireGuard outbound for a Cloudflare WARP account."""
    addrs = [f"{warp.get('v4', '172.16.0.2')}/32"]
    if warp.get("v6"):
        v6 = warp["v6"]
        addrs.append(v6 if "/" in v6 else f"{v6}/128")

    settings: Dict[str, Any] = {
        "secretKey": warp["private_key"],
        "address": addrs,
        "peers": [
            {
                "publicKey": warp["public_key"],
                "endpoint": warp["endpoint"],
                "keepAlive": 25,
            }
        ],
        "reserved": warp.get("reserved", [0, 0, 0]),
        "mtu": int(warp.get("mtu", 1280)),
    }
    if noise_enabled and not dialer_proxy:
        settings["wnoise"] = "quic"
        settings["wnoisecount"] = "10-15"
        settings["wnoisedelay"] = "10-20"
        settings["wpayloadsize"] = "5-10"

    out: Dict[str, Any] = {"tag": tag, "protocol": "wireguard", "settings": settings}
    if dialer_proxy:
        out["streamSettings"] = {"sockopt": {"dialerProxy": dialer_proxy}}
    return out


def build_xray_runtime_config(
    target_kind: str,
    warp: Optional[Dict[str, Any]] = None,
    node: Optional[Dict[str, Any]] = None,
    proxy_port: int = 8083,
    stats_port: int = 8084,
    settings: Optional[Dict[str, Any]] = None,
    chain_warp: bool = False,
    android_tun_fd: bool = False,
) -> Dict[str, Any]:
    """Build a complete runnable Xray JSON config for Windows Desktop or Android TUN."""
    cfg_settings = settings or {}
    noise_enabled = bool(cfg_settings.get("noise_enabled", True))
    fragment_enabled = bool(cfg_settings.get("fragment_enabled", True))
    frag_len = str(cfg_settings.get("fragment_length", "10-20") or "10-20")
    frag_int = str(cfg_settings.get("fragment_interval", "10-20") or "10-20")
    clean_cdn_ip = str(cfg_settings.get("clean_cdn_ip", "") or "")

    inbounds: List[Dict[str, Any]] = [
        {
            "tag": "mixed-in",
            "port": proxy_port,
            "listen": "127.0.0.1",
            "protocol": "mixed",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        }
    ]
    if android_tun_fd:
        inbounds.append(
            {
                "tag": "tun",
                "protocol": "tun",
                "settings": {"name": "xray0", "MTU": 1280, "userLevel": 8},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        )
    else:
        inbounds.append(
            {
                "tag": "api-in",
                "port": stats_port,
                "listen": "127.0.0.1",
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        )

    outbounds: List[Dict[str, Any]] = []
    use_frag_dialer = False

    if chain_warp and warp and node:
        # 2-Hop Chain: traffic -> proxy (WARP) --dialerProxy--> relay (VLESS/Trojan) [--> fragment]
        need_frag = fragment_enabled and node.get("security") == "tls"
        relay_out = node_to_xray_outbound(
            node,
            tag="relay",
            clean_cdn_ip=clean_cdn_ip,
            dialer_proxy="fragment" if need_frag else None,
        )
        if not relay_out:
            raise ValueError("Unsupported relay node protocol for WARP chaining")
        warp_out = warp_to_xray_outbound(warp, tag="proxy", noise_enabled=False, dialer_proxy="relay")
        outbounds.extend([warp_out, relay_out])
        use_frag_dialer = need_frag
    elif target_kind == "warp" and warp:
        outbounds.append(warp_to_xray_outbound(warp, tag="proxy", noise_enabled=noise_enabled))
    elif node:
        need_frag = fragment_enabled and node.get("security") == "tls"
        primary_out = node_to_xray_outbound(
            node,
            tag="proxy",
            clean_cdn_ip=clean_cdn_ip,
            dialer_proxy="fragment" if need_frag else None,
        )
        if not primary_out:
            raise ValueError(f"Unsupported protocol for Xray core: {node.get('protocol')}")
        outbounds.append(primary_out)
        use_frag_dialer = need_frag
    else:
        raise ValueError("No valid target node or WARP profile provided")

    if use_frag_dialer:
        outbounds.append(
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "AsIs",
                    "fragment": {
                        "packets": "tlshello",
                        "length": frag_len,
                        "interval": frag_int,
                    },
                },
                "streamSettings": {"sockopt": {"tcpKeepAliveIdle": 100, "tcpNoDelay": True}},
            }
        )

    outbounds.append({"tag": "direct", "protocol": "freedom"})
    outbounds.append({"tag": "block", "protocol": "blackhole"})

    rules: List[Dict[str, Any]] = []
    if not android_tun_fd:
        rules.append({"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"})
    rules.extend(
        [
            {"type": "field", "domain": ["regexp:.*\\.ir$"], "outboundTag": "direct"},
            {"type": "field", "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "outboundTag": "direct"},
        ]
    )

    return {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]} if not android_tun_fd else None,
        "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def build_batch_probe_config(nodes: List[Dict[str, Any]], ports: List[int], clean_cdn_ip: str = "") -> Dict[str, Any]:
    """Build a single multi-inbound Xray config to probe multiple nodes concurrently without port collisions."""
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []

    for idx, (node, port) in enumerate(zip(nodes, ports)):
        in_tag = f"probe-in-{idx}"
        out_tag = f"probe-out-{idx}"
        out = node_to_xray_outbound(node, tag=out_tag, clean_cdn_ip=clean_cdn_ip)
        if not out:
            continue
        inbounds.append(
            {
                "tag": in_tag,
                "port": port,
                "listen": "127.0.0.1",
                "protocol": "mixed",
                "settings": {"auth": "noauth", "udp": False},
            }
        )
        outbounds.append(out)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

    outbounds.append({"tag": "direct", "protocol": "freedom"})
    return {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
