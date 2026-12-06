"""Multi-source, multi-protocol subscription parser and concurrent health/latency tester."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://", "wireguard://")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f<>\"']")


def sanitize_remark(raw: str, fallback: str = "Aether Node") -> str:
    if not raw:
        return fallback
    cleaned = urllib.parse.unquote(raw)
    cleaned = CONTROL_CHARS_RE.sub("", cleaned).strip()
    return cleaned[:60] if cleaned else fallback


def _safe_b64decode(text: str) -> bytes:
    cleaned = text.strip().replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned)


def parse_proxy_uri(uri: str) -> Optional[Dict[str, Any]]:
    """Parse supported proxy URI schemes into a normalized structured dictionary."""
    line = uri.strip()
    lower = line.lower()
    if not any(lower.startswith(scheme) for scheme in SUPPORTED_SCHEMES):
        return None

    try:
        if lower.startswith("vmess://"):
            raw_json = _safe_b64decode(line[8:]).decode("utf-8", errors="ignore")
            data = json.loads(raw_json)
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            if not host or not (1 <= port <= 65535):
                return None
            net_type = str(data.get("net", "tcp") or "tcp").lower()
            tls_val = str(data.get("tls", "") or "").lower()
            sni = str(data.get("sni") or data.get("host") or host).strip()
            return {
                "uri": line,
                "protocol": "vmess",
                "host": host,
                "port": port,
                "uuid": str(data.get("id", "")),
                "alter_id": int(data.get("aid", 0) or 0),
                "network": net_type,
                "security": "tls" if tls_val == "tls" else "none",
                "sni": sni,
                "host_header": str(data.get("host", "")),
                "path": str(data.get("path", "/") or "/"),
                "remark": sanitize_remark(str(data.get("ps", "")), "VMess Node"),
                "type_badge": f"VMess/{net_type.upper()}",
                "alive": None,
                "latency": None,
            }

        if lower.startswith("ss://"):
            # Support SIP002 ss://userinfo@host:port#remark and legacy ss://base64(method:pass@host:port)#remark
            remark = "Shadowsocks"
            body = line[5:]
            if "#" in body:
                body, frag = body.split("#", 1)
                remark = sanitize_remark(frag, "Shadowsocks")
            body_no_q = body.split("?", 1)[0]
            if "@" in body_no_q:
                user_part, host_port = body_no_q.rsplit("@", 1)
                try:
                    decoded_user = _safe_b64decode(user_part).decode("utf-8", errors="ignore")
                except Exception:
                    decoded_user = urllib.parse.unquote(user_part)
            else:
                decoded_all = _safe_b64decode(body_no_q).decode("utf-8", errors="ignore")
                if "@" not in decoded_all:
                    return None
                decoded_user, host_port = decoded_all.rsplit("@", 1)

            if ":" not in decoded_user or ":" not in host_port:
                return None
            method, password = decoded_user.split(":", 1)
            # Handle [ipv6]:port or ipv4:port
            if host_port.startswith("[") and "]:" in host_port:
                host, port_s = host_port[1:].split("]:", 1)
            else:
                host, port_s = host_port.rsplit(":", 1)
            port = int(port_s)
            if not host or not (1 <= port <= 65535):
                return None
            return {
                "uri": line,
                "protocol": "ss",
                "host": host,
                "port": port,
                "method": method,
                "password": password,
                "network": "tcp",
                "security": "none",
                "sni": "",
                "remark": remark,
                "type_badge": "Shadowsocks",
                "alive": None,
                "latency": None,
            }

        parsed = urllib.parse.urlsplit(line)
        scheme = parsed.scheme.lower()
        protocol = "hy2" if scheme in ("hy2", "hysteria2") else scheme
        host = parsed.hostname or ""
        port = parsed.port or (443 if protocol in ("vless", "trojan", "hy2", "tuic") else 2408)
        if not host or not (1 <= port <= 65535):
            return None

        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        get_q = lambda k, default="": (qs.get(k, [default])[0] or default).strip()

        security = get_q("security", "none").lower()
        if protocol in ("hy2", "tuic") and security == "none":
            security = "tls"
        net_type = get_q("type", "tcp" if protocol not in ("hy2", "tuic", "wireguard") else "udp").lower()
        sni = get_q("sni") or get_q("peer") or host
        host_hdr = get_q("host") or sni
        path = urllib.parse.unquote(get_q("path", "/"))
        flow = get_q("flow")
        pbk = get_q("pbk")
        sid = get_q("sid")
        fp = get_q("fp", "chrome")

        badge = protocol.upper()
        if security == "reality":
            badge = "Reality"
        elif net_type in ("ws", "xhttp", "grpc", "httpupgrade"):
            badge = f"{protocol.upper()}/{net_type.upper()}"

        return {
            "uri": line,
            "protocol": protocol,
            "host": host,
            "port": port,
            "uuid": urllib.parse.unquote(parsed.username or ""),
            "network": net_type,
            "security": security,
            "sni": sni,
            "host_header": host_hdr,
            "path": path,
            "flow": flow,
            "pbk": pbk,
            "sid": sid,
            "fp": fp,
            "query_params": {k: v[0] for k, v in qs.items()},
            "remark": sanitize_remark(parsed.fragment, f"{protocol.upper()} Node"),
            "type_badge": badge,
            "alive": None,
            "latency": None,
        }
    except Exception:
        return None


def decode_subscription_payload(raw_bytes: bytes) -> List[str]:
    """Decode plain text or Base64 subscription payload into raw URI lines."""
    text = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not text:
        return []

    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if any(ln.lower().startswith(SUPPORTED_SCHEMES) for ln in lines[:10]):
        return lines

    # Try base64 decoding whole payload
    try:
        decoded = _safe_b64decode(text).decode("utf-8", errors="ignore")
        return [ln.strip() for ln in decoded.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    except Exception:
        return []


def fetch_all_subscriptions(
    sources: List[Dict[str, Any]],
    custom_nodes: List[Dict[str, Any]],
    max_per_source: int = 120,
) -> Dict[str, Any]:
    """Fetch enabled subscription URLs concurrently and merge with custom nodes."""
    enabled_sources = [s for s in sources if s.get("enabled")]
    raw_uris: List[str] = [n["uri"] for n in custom_nodes if n.get("uri")]
    source_errors: List[str] = []

    def fetch_one(src: Dict[str, Any]) -> List[str]:
        req = urllib.request.Request(src["url"], headers={"User-Agent": "v2rayNG/1.8.12"})
        with urllib.request.urlopen(req, timeout=7) as resp:
            data = resp.read()
        return decode_subscription_payload(data)[:max_per_source]

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        future_map = {ex.submit(fetch_one, src): src for src in enabled_sources}
        for fut in concurrent.futures.as_completed(future_map):
            src = future_map[fut]
            try:
                raw_uris.extend(fut.result())
            except Exception:
                source_errors.append(src.get("name", src.get("url", "unknown")))

    parsed_nodes: List[Dict[str, Any]] = []
    seen = set()
    for uri in raw_uris:
        node = parse_proxy_uri(uri)
        if not node:
            continue
        dedup_key = (node["protocol"], node["host"], node["port"], node.get("uuid") or node.get("password") or node["uri"])
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        parsed_nodes.append(node)

    return {
        "nodes": parsed_nodes,
        "errors": source_errors,
    }


def probe_node(node: Dict[str, Any], timeout: float = 1.5) -> Dict[str, Any]:
    """Perform a real TCP (and TLS handshake check for TLS nodes) latency probe on a proxy node."""
    proto = node.get("protocol", "")
    host = node.get("host", "")
    port = int(node.get("port", 0))
    security = node.get("security", "none")

    # Skip QUIC/UDP-only protocols from TCP connect test so they aren't falsely rejected
    if proto in ("hy2", "tuic", "wireguard") or node.get("network") == "udp":
        return {**node, "alive": True, "latency": 999.0, "probe_note": "UDP/QUIC"}

    sock = None
    tls_sock = None
    try:
        t0 = time.perf_counter()
        sock = socket.create_connection((host, port), timeout=timeout)
        if security == "tls":
            ctx = ssl._create_unverified_context()
            sni = node.get("sni") or host
            tls_sock = ctx.wrap_socket(sock, server_hostname=sni if "." in sni else None)
        latency = round((time.perf_counter() - t0) * 1000, 1)
        return {**node, "alive": True, "latency": latency}
    except Exception:
        return {**node, "alive": False, "latency": None}
    finally:
        try:
            if tls_sock:
                tls_sock.close()
            elif sock:
                sock.close()
        except Exception:
            pass


def probe_nodes_concurrent(nodes: List[Dict[str, Any]], max_test: int = 75) -> List[Dict[str, Any]]:
    """Test up to `max_test` nodes concurrently and return alive nodes first sorted by latency."""
    sample = nodes[:max_test]
    tested: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        futures = [ex.submit(probe_node, node) for node in sample]
        for fut in concurrent.futures.as_completed(futures):
            tested.append(fut.result())

    alive = [n for n in tested if n.get("alive")]
    dead = [n for n in tested if not n.get("alive")]
    alive.sort(key=lambda x: x["latency"] if x["latency"] is not None else 99999.0)
    return alive + dead
