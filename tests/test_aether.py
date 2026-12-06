"""Comprehensive automated tests for Aether VPN v3.0 core modules, Xray config validation, and API endpoints."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from aether_core.emergency import build_chain_profile, build_dnstt_profile, build_usque_profile
from aether_core.formats import detect_client_format, render_subscription
from aether_core.network import classify_adapter, parse_windows_ipconfig
from aether_core.scanner import build_wireguard_initiation
from aether_core.storage import AetherStore, hash_pin, verify_pin
from aether_core.subscriptions import decode_subscription_payload, parse_proxy_uri
from aether_core.xray_config import build_batch_probe_config, build_xray_runtime_config, find_core_binaries
from aether_core.warp import build_warp_exports, decode_client_id_reserved
from server import create_app


def test_lan_ip_prioritizes_wifi_over_tun_and_apipa():
    sample_ipconfig = """
Windows IP Configuration

Unknown adapter tun0:

   IPv4 Address. . . . . . . . . . . : 172.19.0.1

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

    trojan = "trojan://secretpass@tr.example.com:443?security=tls&type=ws&path=%2Ftr#TrojanNode"
    assert parse_proxy_uri(trojan)["protocol"] == "trojan"

    hy2 = "hy2://pass123@hy.example.com:8443?sni=bing.com#Hy2Node"
    assert parse_proxy_uri(hy2)["protocol"] == "hy2"

    b64_sub = base64.b64encode("\n".join([vless, trojan, hy2]).encode())
    assert len(decode_subscription_payload(b64_sub)) == 3


def test_xray_runtime_chain_fragment_and_batch_probe_configs(tmp_path: Path):
    warp = {
        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "v4": "172.16.0.2",
        "v6": "2606:4700:110::2",
        "reserved": [143, 148, 49],
        "endpoint": "188.114.96.1:2408",
        "mtu": 1280,
    }
    node = parse_proxy_uri(
        "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443"
        "?security=tls&type=ws&host=cdn.example.com&sni=cdn.example.com&path=%2Fws#CF-Node"
    )
    assert node is not None
    settings = {
        "fragment_enabled": True,
        "fragment_length": "10-20",
        "fragment_interval": "10-20",
        "clean_cdn_ip": "104.16.132.229",
        "noise_enabled": True,
    }

    chain_cfg = build_xray_runtime_config(
        target_kind="chain",
        warp=warp,
        node=node,
        settings=settings,
        chain_warp=True,
    )
    assert chain_cfg["outbounds"][0]["protocol"] == "wireguard"
    assert chain_cfg["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] == "relay"
    assert chain_cfg["outbounds"][1]["settings"]["vnext"][0]["address"] == "104.16.132.229"
    assert chain_cfg["outbounds"][2]["tag"] == "fragment"

    # Validate directly with local xray.exe if installed
    xray_bin = find_core_binaries().get("xray")
    if xray_bin:
        cfg_file = tmp_path / "chain_test.json"
        cfg_file.write_text(json.dumps({k: v for k, v in chain_cfg.items() if v is not None}), encoding="utf-8")
        res = subprocess.run([xray_bin, "run", "-test", "-c", str(cfg_file)], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr or res.stdout

    batch_cfg = build_batch_probe_config([node, node], [19001, 19002])
    assert len(batch_cfg["inbounds"]) == 2
    assert batch_cfg["routing"]["rules"][1]["outboundTag"] == "probe-out-1"


def test_emergency_profiles_and_subscription_formats():
    dnstt = build_dnstt_profile("t.example.com", "abcd", "https://dns.google/dns-query")
    assert "dnstt-client" in dnstt["command"]
    assert "socks5://127.0.0.1:7000" == dnstt["local_socks"]

    usque = build_usque_profile("162.159.197.1:443")
    assert "usque socks" in usque["connect_cmd"]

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
    settings = {"clean_cdn_ip": "104.16.132.229", "fragment_length": "10-20", "fragment_interval": "10-20"}

    assert detect_client_format("ClashMetaForAndroid/2.8", "auto") == "clash"
    assert detect_client_format("HiddifyNext/2.0", "auto") == "singbox"
    assert detect_client_format("v2rayNG/1.8.12", "xray-chain") == "xray-chain"

    clash_out = render_subscription("clash", warp, [node], settings)
    assert len(yaml.safe_load(clash_out["content"])["proxies"]) == 2

    sb_out = render_subscription("singbox", warp, [node], settings)
    tags = [o["tag"] for o in json.loads(sb_out["content"])["outbounds"]]
    assert "warp-free" in tags and "node-1" in tags

    chain_sub = render_subscription("xray-chain", warp, [node], settings)
    assert json.loads(chain_sub["content"])["outbounds"][0]["protocol"] == "wireguard"

    chain_res = build_chain_profile(warp, node, settings)
    assert chain_res["ready"] is True


def test_storage_persistence_and_pin_hashing(tmp_path: Path):
    db_file = str(tmp_path / "test_aether.db")
    store = AetherStore(db_file)
    h = hash_pin("2468")
    assert verify_pin("2468", h) is True
    assert verify_pin("0000", h) is False

    store.update_settings({"pin_hash": h, "lan_auth_enabled": True})
    reloaded = AetherStore(db_file)
    assert reloaded.get_settings()["lan_auth_enabled"] is True


def test_api_v3_security_tunnel_emergency_and_auth(tmp_path: Path):
    app = create_app(db_path=str(tmp_path / "api_test.db"), enable_background_tasks=False)
    client = TestClient(app)

    # 1. Strict CSP & Security Headers
    html_res = client.get("/")
    assert html_res.status_code == 200
    assert "script-src 'self'" in html_res.headers["content-security-policy"]
    assert "'unsafe-inline'" not in html_res.headers["content-security-policy"]
    assert html_res.headers["x-frame-options"] == "DENY"

    # 2. Tunnel & Emergency endpoints
    tun_st = client.get("/api/tunnel/status")
    assert tun_st.status_code == 200
    assert tun_st.json()["tunnel"]["proxy_port"] == 8083
    assert client.post("/api/tunnel/system-proxy", json={"enabled": True}).status_code == 400

    em_res = client.get("/api/emergency/configs")
    assert em_res.status_code == 200
    assert "dnstt" in em_res.json() and "usque" in em_res.json()

    # 3. Nonexistent core_path rejected
    assert client.post("/api/settings", json={"core_path": "C:\\nonexistent_xray_123.exe"}).status_code == 400

    # 4. Toolkit catalog & valid download + traversal blocked
    dl_res = client.get("/api/toolkit/cf_worker/download")
    assert dl_res.status_code == 200 and "cloudflare:sockets" in dl_res.text
    assert client.get("/api/toolkit/../../server.py/download").status_code == 404

    # 5. QR DoS protection & SSRF protection
    assert client.get("/api/qr", params={"text": "a" * 3000}).status_code == 422
    assert client.post("/api/subs/sources", json={"name": "bad", "url": "http://127.0.0.1:8080/secret"}).status_code == 400

    # 6. Custom node + PIN auth enforcement
    add_node = client.post(
        "/api/custom-nodes",
        json={"uri": "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws#MyNode"},
    )
    assert add_node.status_code == 200

    sec_res = client.post(
        "/api/settings",
        json={"pin": "7788", "lan_auth_enabled": True, "sub_token_required": True},
    )
    sub_token = sec_res.json()["sub_token"]

    assert client.get("/api/status").json()["status"] == "locked"
    assert client.get("/api/tunnel/status").status_code == 401
    assert client.get("/api/sub").status_code == 401

    with patch("server.fetch_all_subscriptions", return_value={"nodes": [parse_proxy_uri(add_node.json()["node"]["uri"])], "errors": []}):
        assert client.get("/api/sub", params={"token": sub_token}).status_code == 200

    assert client.post("/api/auth/login", json={"pin": "7788"}).status_code == 200
    assert client.get("/api/status").json()["status"] == "online"
