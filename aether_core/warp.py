"""Cloudflare WARP registration, reserved byte extraction, Noise/AmneziaWG exports."""

from __future__ import annotations

import base64
import datetime
import json
import urllib.parse
import urllib.request
from typing import Any, Dict, List

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

CLOUDFLARE_WARP_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
CLOUDFLARE_REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"


def decode_client_id_reserved(client_id_b64: str) -> List[int]:
    """Decode Cloudflare WARP base64 `client_id` into the 3-byte WireGuard reserved header."""
    if not client_id_b64:
        return [0, 0, 0]
    try:
        padded = client_id_b64 + "=" * (-len(client_id_b64) % 4)
        raw = base64.b64decode(padded)
        if len(raw) >= 3:
            return [int(raw[0]), int(raw[1]), int(raw[2])]
    except Exception:
        pass
    return [0, 0, 0]


def build_warp_exports(account: Dict[str, Any], noise_enabled: bool = True) -> Dict[str, Any]:
    """Build standard `wireguard://`, `.conf`, and AmneziaWG `.conf` exports from account state."""
    priv_b64 = account["private_key"]
    cf_pub = account.get("public_key", CLOUDFLARE_WARP_PUBKEY)
    v4 = account.get("v4", "172.16.0.2")
    v6 = account.get("v6", "")
    endpoint = account.get("endpoint", "188.114.96.1:2408")
    reserved = account.get("reserved", [0, 0, 0])
    mtu = int(account.get("mtu", 1280))

    v4_cidr = v4 if "/" in v4 else f"{v4}/32"
    v6_cidr = (v6 if "/" in v6 else f"{v6}/128") if v6 else ""
    addr_list = f"{v4_cidr},{v6_cidr}" if v6_cidr else v4_cidr
    reserved_str = ",".join(str(x) for x in reserved[:3])

    params = {
        "publickey": cf_pub,
        "address": addr_list,
        "reserved": reserved_str,
        "mtu": str(mtu),
    }
    if noise_enabled:
        # Xray / v2rayN WireGuard anti-DPI noise parameters
        params["wnoise"] = "quic"
        params["wnoisecount"] = "10-15"
        params["wnoisedelay"] = "10-20"
        params["wpayloadsize"] = "5-10"

    query = urllib.parse.urlencode(params, safe=",")
    wg_uri = (
        f"wireguard://{urllib.parse.quote(priv_b64, safe='')}@{endpoint}"
        f"?{query}#%E2%9A%A1%20Aether%20WARP%20Free"
    )

    conf_text = (
        "[Interface]\n"
        f"PrivateKey = {priv_b64}\n"
        f"Address = {addr_list}\n"
        "DNS = 1.1.1.1, 1.0.0.1\n"
        f"MTU = {mtu}\n\n"
        "[Peer]\n"
        f"PublicKey = {cf_pub}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        f"Endpoint = {endpoint}\n"
    )

    amnezia_conf = (
        "[Interface]\n"
        f"PrivateKey = {priv_b64}\n"
        f"Address = {addr_list}\n"
        "DNS = 1.1.1.1, 1.0.0.1\n"
        f"MTU = {mtu}\n"
        "Jc = 4\n"
        "Jmin = 40\n"
        "Jmax = 70\n"
        "S1 = 0\n"
        "S2 = 0\n"
        "H1 = 1\n"
        "H2 = 2\n"
        "H3 = 3\n"
        "H4 = 4\n\n"
        "[Peer]\n"
        f"PublicKey = {cf_pub}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        f"Endpoint = {endpoint}\n"
    )

    return {
        **account,
        "endpoint": endpoint,
        "reserved": reserved[:3],
        "reserved_str": reserved_str,
        "mtu": mtu,
        "noise_enabled": noise_enabled,
        "uri": wg_uri,
        "conf": conf_text,
        "amnezia_conf": amnezia_conf,
    }


def register_warp_account(
    best_endpoint: str = "188.114.96.1:2408",
    noise_enabled: bool = True,
    proxy_port: int = 10808,
) -> Dict[str, Any]:
    """Register a fresh free Cloudflare WARP keypair and return full export configs."""
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = base64.b64encode(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()
    pub_b64 = base64.b64encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    iso_now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
    payload = {
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": iso_now,
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
    }
    req = urllib.request.Request(
        CLOUDFLARE_REG_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": "okhttp/3.12.1",
        },
    )

    reg_data: Dict[str, Any]
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            reg_data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        proxy_handler = urllib.request.ProxyHandler(
            {"http": f"http://127.0.0.1:{proxy_port}", "https": f"http://127.0.0.1:{proxy_port}"}
        )
        opener = urllib.request.build_opener(proxy_handler)
        with opener.open(req, timeout=8) as resp:
            reg_data = json.loads(resp.read().decode("utf-8"))

    config = reg_data.get("config", {})
    peers = config.get("peers", [{}])
    peer0 = peers[0] if peers else {}
    cf_public_key = peer0.get("public_key", CLOUDFLARE_WARP_PUBKEY)
    addresses = config.get("interface", {}).get("addresses", {})
    v4_addr = addresses.get("v4", "172.16.0.2")
    v6_addr = addresses.get("v6", "")

    client_id = config.get("client_id") or peer0.get("client_id") or ""
    reserved = decode_client_id_reserved(client_id)

    account = {
        "id": reg_data.get("id", ""),
        "private_key": priv_b64,
        "public_key": cf_public_key,
        "v4": v4_addr,
        "v6": v6_addr,
        "client_id": client_id,
        "reserved": reserved,
        "endpoint": best_endpoint,
        "mtu": 1280,
    }
    return build_warp_exports(account, noise_enabled=noise_enabled)
