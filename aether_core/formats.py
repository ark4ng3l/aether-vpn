"""Smart multi-format subscription renderer (Base64 URI, Clash/Mihomo YAML, Sing-box JSON, Xray Fragment JSON)."""

from __future__ import annotations

import base64
import json
import urllib.parse
from typing import Any, Dict, List, Optional

import yaml


def detect_client_format(user_agent: str = "", requested_format: str = "auto") -> str:
    """Resolve output format from explicit query parameter or client User-Agent header."""
    fmt = (requested_format or "auto").strip().lower()
    if fmt in ("base64", "raw", "clash", "singbox", "xray", "xray-chain"):
        return fmt

    ua = (user_agent or "").lower()
    if any(k in ua for k in ("clash", "mihomo", "stash")):
        return "clash"
    if any(k in ua for k in ("sing-box", "singbox", "sfa", "sfi", "hiddify", "nekobox")):
        return "singbox"
    return "base64"


def _apply_cdn_override(uri: str, clean_cdn_ip: str) -> str:
    """Replace CDN host address in WS/XHTTP/gRPC TLS URIs with a verified Clean IP while keeping SNI/Host."""
    if not clean_cdn_ip:
        return uri
    lower = uri.lower()
    if not (lower.startswith("vless://") or lower.startswith("trojan://")):
        return uri
    if "security=tls" not in lower or ("type=ws" not in lower and "type=xhttp" not in lower and "type=grpc" not in lower):
        return uri
    try:
        parsed = urllib.parse.urlsplit(uri)
        host = parsed.hostname
        if not host or host == clean_cdn_ip:
            return uri
        port_part = f":{parsed.port}" if parsed.port else ""
        userinfo = f"{parsed.username}@" if parsed.username else ""
        new_netloc = f"{userinfo}{clean_cdn_ip}{port_part}"
        return urllib.parse.urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))
    except Exception:
        return uri


def _node_to_clash_proxy(node: Dict[str, Any], idx: int) -> Optional[Dict[str, Any]]:
    proto = node.get("protocol")
    name = f"{idx + 1}. {node.get('remark', proto)}"[:55]
    host = node.get("host")
    port = int(node.get("port", 443))

    if proto == "vless":
        proxy: Dict[str, Any] = {
            "name": name,
            "type": "vless",
            "server": host,
            "port": port,
            "uuid": node.get("uuid", ""),
            "udp": True,
            "tls": node.get("security") in ("tls", "reality"),
            "network": node.get("network", "tcp"),
        }
        if node.get("flow"):
            proxy["flow"] = node["flow"]
        if node.get("sni"):
            proxy["servername"] = node["sni"]
        if node.get("fp"):
            proxy["client-fingerprint"] = node["fp"]
        if node.get("security") == "reality" and node.get("pbk"):
            proxy["reality-opts"] = {
                "public-key": node["pbk"],
                "short-id": node.get("sid", ""),
            }
        if node.get("network") == "ws":
            proxy["ws-opts"] = {
                "path": node.get("path", "/"),
                "headers": {"Host": node.get("host_header") or node.get("sni") or host},
            }
        return proxy

    if proto == "vmess":
        proxy = {
            "name": name,
            "type": "vmess",
            "server": host,
            "port": port,
            "uuid": node.get("uuid", ""),
            "alterId": int(node.get("alter_id", 0)),
            "cipher": "auto",
            "udp": True,
            "tls": node.get("security") == "tls",
            "network": node.get("network", "tcp"),
        }
        if node.get("sni"):
            proxy["servername"] = node["sni"]
        if node.get("network") == "ws":
            proxy["ws-opts"] = {
                "path": node.get("path", "/"),
                "headers": {"Host": node.get("host_header") or host},
            }
        return proxy

    if proto == "trojan":
        proxy = {
            "name": name,
            "type": "trojan",
            "server": host,
            "port": port,
            "password": node.get("uuid", ""),
            "udp": True,
            "sni": node.get("sni") or host,
        }
        if node.get("network") == "ws":
            proxy["network"] = "ws"
            proxy["ws-opts"] = {
                "path": node.get("path", "/"),
                "headers": {"Host": node.get("host_header") or host},
            }
        return proxy

    if proto == "ss":
        return {
            "name": name,
            "type": "ss",
            "server": host,
            "port": port,
            "cipher": node.get("method", "aes-256-gcm"),
            "password": node.get("password", ""),
            "udp": True,
        }

    if proto == "hy2":
        return {
            "name": name,
            "type": "hysteria2",
            "server": host,
            "port": port,
            "password": node.get("uuid", ""),
            "sni": node.get("sni") or host,
            "skip-cert-verify": True,
        }
    return None


def _warp_to_clash_proxy(warp: Dict[str, Any]) -> Dict[str, Any]:
    ep_host, ep_port = warp["endpoint"].rsplit(":", 1)
    return {
        "name": "⚡ Aether WARP Free",
        "type": "wireguard",
        "server": ep_host,
        "port": int(ep_port),
        "ip": warp.get("v4", "172.16.0.2"),
        "private-key": warp["private_key"],
        "public-key": warp["public_key"],
        "reserved": warp.get("reserved", [0, 0, 0]),
        "mtu": int(warp.get("mtu", 1280)),
        "udp": True,
        "remote-dns-resolve": True,
        "dns": ["1.1.1.1", "8.8.8.8"],
    }


def render_clash_yaml(warp: Optional[Dict[str, Any]], nodes: List[Dict[str, Any]]) -> str:
    proxies: List[Dict[str, Any]] = []
    if warp:
        proxies.append(_warp_to_clash_proxy(warp))
    for idx, node in enumerate(nodes):
        converted = _node_to_clash_proxy(node, idx)
        if converted:
            proxies.append(converted)

    proxy_names = [p["name"] for p in proxies] or ["DIRECT"]
    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "nameserver": ["1.1.1.1", "8.8.8.8"],
        },
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "🚀 Aether Select",
                "type": "select",
                "proxies": ["⚡ Auto Best", *proxy_names, "DIRECT"],
            },
            {
                "name": "⚡ Auto Best",
                "type": "url-test",
                "proxies": proxy_names,
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
            },
        ],
        "rules": [
            "DOMAIN-SUFFIX,ir,DIRECT",
            "GEOIP,IR,DIRECT,no-resolve",
            "IP-CIDR,127.0.0.0/8,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT",
            "MATCH,🚀 Aether Select",
        ],
    }
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


def _node_to_singbox_outbound(node: Dict[str, Any], idx: int) -> Optional[Dict[str, Any]]:
    proto = node.get("protocol")
    tag = f"node-{idx + 1}"
    host = node.get("host")
    port = int(node.get("port", 443))

    if proto == "vless":
        out: Dict[str, Any] = {
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": node.get("uuid", ""),
        }
        if node.get("flow"):
            out["flow"] = node["flow"]
        if node.get("security") in ("tls", "reality"):
            tls_cfg: Dict[str, Any] = {
                "enabled": True,
                "server_name": node.get("sni") or host,
                "utls": {"enabled": True, "fingerprint": node.get("fp") or "chrome"},
            }
            if node.get("security") == "reality" and node.get("pbk"):
                tls_cfg["reality"] = {
                    "enabled": True,
                    "public_key": node["pbk"],
                    "short_id": node.get("sid", ""),
                }
            out["tls"] = tls_cfg
        if node.get("network") == "ws":
            out["transport"] = {
                "type": "ws",
                "path": node.get("path", "/"),
                "headers": {"Host": node.get("host_header") or node.get("sni") or host},
            }
        return out

    if proto == "trojan":
        out = {
            "type": "trojan",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": node.get("uuid", ""),
            "tls": {"enabled": True, "server_name": node.get("sni") or host},
        }
        if node.get("network") == "ws":
            out["transport"] = {
                "type": "ws",
                "path": node.get("path", "/"),
                "headers": {"Host": node.get("host_header") or host},
            }
        return out

    if proto == "vmess":
        out = {
            "type": "vmess",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": node.get("uuid", ""),
            "alter_id": int(node.get("alter_id", 0)),
            "security": "auto",
        }
        if node.get("security") == "tls":
            out["tls"] = {"enabled": True, "server_name": node.get("sni") or host}
        if node.get("network") == "ws":
            out["transport"] = {"type": "ws", "path": node.get("path", "/")}
        return out

    if proto == "hy2":
        return {
            "type": "hysteria2",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": node.get("uuid", ""),
            "tls": {"enabled": True, "server_name": node.get("sni") or host, "insecure": True},
        }
    return None


def render_singbox_json(warp: Optional[Dict[str, Any]], nodes: List[Dict[str, Any]]) -> str:
    outbounds: List[Dict[str, Any]] = []
    node_tags: List[str] = []

    if warp:
        ep_host, ep_port = warp["endpoint"].rsplit(":", 1)
        addrs = [f"{warp.get('v4', '172.16.0.2')}/32"]
        if warp.get("v6"):
            addrs.append(f"{warp['v6']}/128")
        outbounds.append(
            {
                "type": "wireguard",
                "tag": "warp-free",
                "server": ep_host,
                "server_port": int(ep_port),
                "local_address": addrs,
                "private_key": warp["private_key"],
                "peer_public_key": warp["public_key"],
                "reserved": warp.get("reserved", [0, 0, 0]),
                "mtu": int(warp.get("mtu", 1280)),
            }
        )
        node_tags.append("warp-free")

    for idx, node in enumerate(nodes):
        out = _node_to_singbox_outbound(node, idx)
        if out:
            outbounds.append(out)
            node_tags.append(out["tag"])

    if not node_tags:
        node_tags = ["direct"]

    profile = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "remote", "address": "https://1.1.1.1/dns-query", "detour": "proxy"},
                {"tag": "local", "address": "223.5.5.5", "detour": "direct"},
            ],
            "rules": [{"domain_suffix": [".ir"], "server": "local"}],
            "final": "remote",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
        ],
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["auto", *node_tags, "direct"]},
            {"type": "urltest", "tag": "auto", "outbounds": node_tags, "url": "https://www.gstatic.com/generate_204", "interval": "5m"},
            *outbounds,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": {
            "rules": [
                {"domain_suffix": [".ir"], "outbound": "direct"},
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "proxy",
        },
    }
    return json.dumps(profile, indent=2, ensure_ascii=False)


def render_xray_fragment_json(
    node: Optional[Dict[str, Any]],
    fragment_length: str = "10-20",
    fragment_interval: str = "10-20",
    clean_cdn_ip: str = "",
) -> str:
    """Render an Xray client JSON profile with TLS ClientHello Fragmentation (inspired by BPB/XTLS)."""
    target_host = clean_cdn_ip or (node.get("host") if node else "104.16.132.229")
    target_port = int(node.get("port", 443)) if node else 443
    sni = (node.get("sni") if node else "") or "cloudflare.com"
    uuid = (node.get("uuid") if node else "") or "00000000-0000-0000-0000-000000000000"
    path = (node.get("path") if node else "/") or "/"
    net_type = (node.get("network") if node else "ws") or "ws"

    xray_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": target_host,
                            "port": target_port,
                            "users": [{"id": uuid, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": net_type,
                    "security": "tls",
                    "tlsSettings": {"serverName": sni, "fingerprint": "chrome"},
                    "wsSettings": {"path": path, "headers": {"Host": sni}} if net_type == "ws" else None,
                    "sockopt": {"dialerProxy": "fragment"},
                },
            },
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "AsIs",
                    "fragment": {
                        "packets": "tlshello",
                        "length": fragment_length,
                        "interval": fragment_interval,
                    },
                },
                "streamSettings": {"sockopt": {"tcpKeepAliveIdle": 100, "tcpNoDelay": True}},
            },
            {"tag": "direct", "protocol": "freedom"},
        ],
    }
    if xray_cfg["outbounds"][0]["streamSettings"]["wsSettings"] is None:
        del xray_cfg["outbounds"][0]["streamSettings"]["wsSettings"]
    return json.dumps(xray_cfg, indent=2, ensure_ascii=False)


def render_subscription(
    fmt: str,
    warp: Optional[Dict[str, Any]],
    nodes: List[Dict[str, Any]],
    settings: Dict[str, Any],
) -> Dict[str, Any]:
    """Render subscription output in the requested format and return content + media_type."""
    clean_cdn_ip = settings.get("clean_cdn_ip", "")
    # Prefer verified alive nodes first
    alive_first = [n for n in nodes if n.get("alive") is not False][:45]

    if fmt == "clash":
        return {"content": render_clash_yaml(warp, alive_first), "media_type": "text/yaml; charset=utf-8"}

    if fmt == "singbox":
        return {"content": render_singbox_json(warp, alive_first), "media_type": "application/json; charset=utf-8"}

    if fmt == "xray-chain":
        from aether_core.emergency import build_chain_profile

        relay = next(
            (n for n in alive_first if n.get("protocol") in ("vless", "trojan", "vmess")),
            None,
        )
        chain = build_chain_profile(warp, relay, settings)
        return {"content": chain.get("config_json") or json.dumps(chain, ensure_ascii=False), "media_type": "application/json; charset=utf-8"}

    if fmt == "xray":
        tls_node = next((n for n in alive_first if n.get("protocol") == "vless" and n.get("security") == "tls"), None)
        if not tls_node and alive_first:
            tls_node = alive_first[0]
        content = render_xray_fragment_json(
            tls_node,
            fragment_length=settings.get("fragment_length", "10-20"),
            fragment_interval=settings.get("fragment_interval", "10-20"),
            clean_cdn_ip=clean_cdn_ip,
        )
        return {"content": content, "media_type": "application/json; charset=utf-8"}

    uris: List[str] = []
    if warp and warp.get("uri"):
        uris.append(warp["uri"])
    for n in alive_first:
        uris.append(_apply_cdn_override(n["uri"], clean_cdn_ip))

    raw_text = "\n".join(uris)
    if fmt == "raw":
        return {"content": raw_text, "media_type": "text/plain; charset=utf-8"}

    encoded = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")
    return {"content": encoded, "media_type": "text/plain; charset=utf-8"}
