"""Comprehensive automated tests for Aether VPN v2.0 core modules and FastAPI endpoints."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from aether_core.formats import detect_client_format, render_subscription
from aether_core.network import classify_adapter, parse_windows_ipconfig
from aether_core.scanner import build_wireguard_initiation
from aether_core.storage import AetherStore, hash_pin, verify_pin
from aether_core.subscriptions import decode_subscription_payload, parse_proxy_uri
from aether_core.warp import build_warp_exports, decode_client_id_reserved
from server import create_app


def test_lan_ip_prioritizes_wifi_over_tun_and_apipa():
    sample_ipconfig = """
Windows IP Configuration

Unknown adapter tun0:

   IPv4 Address. . . . . . . . . . . : 172.19.0.1
   Subnet Mask . . . . . . . . . . . : 255.255.255.240

Ethernet adapter vEthernet (WSL (Hyper-V firewall)):

   IPv4 Address. . . . . . . . . . . : 172.20.144.1

Ethernet adapter Local Area Connection* 12:

   IPv4 Address. . . . . . . . . . . : 169.254.187.157

Wireless LAN adapter Wi-Fi 2:

   IPv4 Address. . . . . . . . . . . : 172.24.243.11
"""
    adapters = parse_windows_ipconfig(sample_ipconfig)
    ordered = sorted(adapters, key=lambda x: x["rank"])
    assert all(not a["ip"].startswith("169.254.") for a in ordered)
    assert ordered[0]["ip"] == "172.24.243.11"
    assert ordered[0]["kind"] == "wifi"
    assert classify_adapter("tun0", "172.19.0.1")["is_virtual"] is True


def test_warp_reserved_decoding_and_noise_exports():
    # "j5Qx" base64 decodes to bytes [143, 148, 49]
    assert decode_client_id_reserved("j5Qx") == [143, 148, 49]
    assert decode_client_id_reserved("") == [0, 0, 0]

    acc = {
        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "v4": "172.16.0.2",
        "v6": "2606:4700:110::2",
        "reserved": [143, 148, 49],
        "endpoint": "188.114.96.1:2408",
        "mtu": 1280,
    }
    with_noise = build_warp_exports(acc, noise_enabled=True)
    assert "reserved=143,148,49" in with_noise["uri"]
    assert "wnoise=quic" in with_noise["uri"]
    assert "Jc = 4" in with_noise["amnezia_conf"]

    no_noise = build_warp_exports(acc, noise_enabled=False)
    assert "wnoise=" not in no_noise["uri"]


def test_wireguard_initiation_packet_length():
    pkt = build_wireguard_initiation()
    assert len(pkt) == 148
    assert pkt[0] == 1
    pkt2 = build_wireguard_initiation(client_priv_b64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    assert len(pkt2) == 148
    assert pkt2[0] == 1


def test_multi_protocol_uri_parser_and_xss_sanitization():
    vless = (
        "vless://11111111-2222-3333-4444-555555555555@109.69.218.172:443"
        "?encryption=none&security=reality&sni=www.cloudflare.com&pbk=ABC&type=tcp#<script>alert(1)</script>DE-Node"
    )
    parsed_vless = parse_proxy_uri(vless)
    assert parsed_vless is not None
    assert parsed_vless["protocol"] == "vless"
    assert parsed_vless["security"] == "reality"
    assert "<" not in parsed_vless["remark"] and ">" not in parsed_vless["remark"]

    vmess_obj = {
        "v": "2",
        "ps": "VMess-TLS",
        "add": "example.org",
        "port": 443,
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": 0,
        "net": "ws",
        "tls": "tls",
        "sni": "example.org",
        "path": "/ws",
    }
    vmess = "vmess://" + base64.b64encode(json.dumps(vmess_obj).encode()).decode()
    parsed_vmess = parse_proxy_uri(vmess)
    assert parsed_vmess is not None
    assert parsed_vmess["protocol"] == "vmess"
    assert parsed_vmess["network"] == "ws"
    assert parsed_vmess["security"] == "tls"

    trojan = "trojan://secretpass@tr.example.com:443?security=tls&type=ws&path=%2Ftr#TrojanNode"
    parsed_trojan = parse_proxy_uri(trojan)
    assert parsed_trojan is not None
    assert parsed_trojan["protocol"] == "trojan"

    hy2 = "hy2://pass123@hy.example.com:8443?sni=bing.com#Hy2Node"
    parsed_hy2 = parse_proxy_uri(hy2)
    assert parsed_hy2 is not None
    assert parsed_hy2["protocol"] == "hy2"

    # Base64 subscription payload decoding
    raw_sub = "\n".join([vless, trojan, hy2]).encode()
    b64_sub = base64.b64encode(raw_sub)
    decoded_lines = decode_subscription_payload(b64_sub)
    assert len(decoded_lines) == 3


def test_subscription_formats_clash_singbox_xray():
    warp = {
        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "v4": "172.16.0.2",
        "v6": "2606:4700:110::2",
        "reserved": [143, 148, 49],
        "endpoint": "188.114.96.1:2408",
        "mtu": 1280,
        "uri": "wireguard://AAA@188.114.96.1:2408?reserved=143,148,49#WARP",
    }
    node = parse_proxy_uri(
        "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443"
        "?security=tls&type=ws&host=cdn.example.com&sni=cdn.example.com&path=%2Fws#CF-Node"
    )
    assert node is not None
    settings = {"clean_cdn_ip": "104.16.132.229", "fragment_length": "10-20", "fragment_interval": "10-20"}

    assert detect_client_format("ClashMetaForAndroid/2.8", "auto") == "clash"
    assert detect_client_format("HiddifyNext/2.0", "auto") == "singbox"
    assert detect_client_format("v2rayNG/1.8.12", "auto") == "base64"

    clash_out = render_subscription("clash", warp, [node], settings)
    parsed_yaml = yaml.safe_load(clash_out["content"])
    assert len(parsed_yaml["proxies"]) == 2
    assert parsed_yaml["proxies"][0]["type"] == "wireguard"

    sb_out = render_subscription("singbox", warp, [node], settings)
    parsed_sb = json.loads(sb_out["content"])
    tags = [o["tag"] for o in parsed_sb["outbounds"]]
    assert "warp-free" in tags and "node-1" in tags

    xray_out = render_subscription("xray", warp, [node], settings)
    parsed_xray = json.loads(xray_out["content"])
    assert parsed_xray["outbounds"][0]["settings"]["vnext"][0]["address"] == "104.16.132.229"
    assert parsed_xray["outbounds"][1]["settings"]["fragment"]["packets"] == "tlshello"

    b64_out = render_subscription("base64", warp, [node], settings)
    decoded = base64.b64decode(b64_out["content"]).decode()
    assert "@104.16.132.229:443" in decoded


def test_storage_persistence_and_pin_hashing(tmp_path: Path):
    db_file = str(tmp_path / "test_aether.db")
    store = AetherStore(db_file)
    h = hash_pin("2468")
    assert verify_pin("2468", h) is True
    assert verify_pin("0000", h) is False

    store.update_settings({"pin_hash": h, "lan_auth_enabled": True})
    reloaded = AetherStore(db_file)
    assert reloaded.get_settings()["lan_auth_enabled"] is True


def test_api_security_headers_auth_toolkit_and_ssrf_protection(tmp_path: Path):
    app = create_app(db_path=str(tmp_path / "api_test.db"))
    client = TestClient(app)

    # 1. Strict CSP & Security Headers + no inline scripts
    html_res = client.get("/")
    assert html_res.status_code == 200
    assert "script-src 'self'" in html_res.headers["content-security-policy"]
    assert "'unsafe-inline'" not in html_res.headers["content-security-policy"]
    assert html_res.headers["x-frame-options"] == "DENY"

    # 2. Toolkit catalog & valid download
    tk_res = client.get("/api/toolkit")
    assert tk_res.status_code == 200
    assert len(tk_res.json()["items"]) >= 5
    dl_res = client.get("/api/toolkit/cf_worker/download")
    assert dl_res.status_code == 200
    assert "cloudflare:sockets" in dl_res.text

    # Path traversal / unknown key blocked
    assert client.get("/api/toolkit/../../server.py/download").status_code == 404
    assert client.get("/api/toolkit/invalid_key/content").status_code == 404

    # 3. QR length DoS limit
    assert client.get("/api/qr", params={"text": "a" * 3000}).status_code == 422

    # 4. SSRF protection on custom subscription URLs
    ssrf_res = client.post("/api/subs/sources", json={"name": "bad", "url": "http://127.0.0.1:8080/secret"})
    assert ssrf_res.status_code == 400

    # 5. Add custom node & verify persistence in /api/sub
    add_node = client.post(
        "/api/custom-nodes",
        json={"uri": "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws#MyNode"},
    )
    assert add_node.status_code == 200
    with patch("server.fetch_all_subscriptions", return_value={"nodes": [parse_proxy_uri(add_node.json()["node"]["uri"])], "errors": []}):
        sub_res = client.get("/api/sub", params={"format": "raw"})
        assert sub_res.status_code == 200
        assert "MyNode" in sub_res.text

    # 6. Enable LAN PIN + Private Sub Token and verify enforcement (TestClient host is 'testclient' != 127.0.0.1)
    sec_res = client.post(
        "/api/settings",
        json={"pin": "7788", "lan_auth_enabled": True, "sub_token_required": True},
    )
    assert sec_res.status_code == 200
    sub_token = sec_res.json()["sub_token"]

    # Unauthenticated LAN requests blocked
    assert client.get("/api/status").json()["status"] == "locked"
    assert client.get("/api/toolkit").status_code == 401
    assert client.get("/api/sub").status_code == 401

    # Valid sub token works
    with patch("server.fetch_all_subscriptions", return_value={"nodes": [parse_proxy_uri(add_node.json()["node"]["uri"])], "errors": []}):
        assert client.get("/api/sub", params={"token": sub_token}).status_code == 200

    # Login with PIN restores dashboard access via HttpOnly session cookie
    assert client.post("/api/auth/login", json={"pin": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"pin": "7788"}).status_code == 200
    assert client.get("/api/status").json()["status"] == "online"
    assert client.get("/api/toolkit").status_code == 200
