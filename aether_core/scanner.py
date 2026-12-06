"""Real WireGuard Noise_IKpsk2 UDP handshake scanner and Cloudflare TLS/HTTP trace scanner."""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import os
import random
import socket
import ssl
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CLOUDFLARE_WARP_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

WARP_PORTS = [2408, 500, 1701, 4500, 854, 859, 894, 908, 939, 987, 1018, 2506]
WARP_CANDIDATE_PREFIXES = [
    "162.159.192",
    "162.159.193",
    "162.159.195",
    "188.114.96",
    "188.114.97",
    "188.114.98",
    "188.114.99",
]

CDN_CANDIDATE_PREFIXES = [
    "104.16.132",
    "104.17.150",
    "104.18.20",
    "104.19.140",
    "104.21.30",
    "104.22.10",
    "172.67.70",
    "172.67.180",
    "172.67.182",
    "162.159.135",
    "188.114.96",
    "188.114.97",
]


def _blake2s(data: bytes, key: bytes = b"") -> bytes:
    return hashlib.blake2s(data, key=key, digest_size=32).digest()


def _hmac_blake2s(key: bytes, data: bytes) -> bytes:
    if len(key) > 64:
        key = hashlib.blake2s(key, digest_size=32).digest()
    key = key.ljust(64, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return hashlib.blake2s(opad + hashlib.blake2s(ipad + data, digest_size=32).digest(), digest_size=32).digest()


def _kdf1(key: bytes, inp: bytes) -> bytes:
    return _hmac_blake2s(_hmac_blake2s(key, inp), b"\x01")


def _kdf2(key: bytes, inp: bytes) -> Tuple[bytes, bytes]:
    prk = _hmac_blake2s(key, inp)
    t1 = _hmac_blake2s(prk, b"\x01")
    t2 = _hmac_blake2s(prk, t1 + b"\x02")
    return t1, t2


def _tai64n_now() -> bytes:
    ns = time.time_ns()
    secs = (ns // 1_000_000_000) + 4611686018427387914
    nanos = ns % 1_000_000_000
    return struct.pack(">QI", secs, nanos)


def build_wireguard_initiation(
    client_priv: Optional[x25519.X25519PrivateKey] = None,
    peer_pub_b64: str = CLOUDFLARE_WARP_PUBKEY,
    client_priv_b64: Optional[str] = None,
) -> bytes:
    """Build a cryptographically valid 148-byte WireGuard Handshake Initiation packet (Noise_IKpsk2)."""
    if client_priv is None and client_priv_b64:
        raw_priv = base64.b64decode(client_priv_b64)
        client_priv = x25519.X25519PrivateKey.from_private_bytes(raw_priv)
    if client_priv is None:
        client_priv = x25519.X25519PrivateKey.generate()

    peer_pub_bytes = base64.b64decode(peer_pub_b64)
    peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
    client_pub_bytes = client_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    ck = _blake2s(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
    h = _blake2s(ck + b"WireGuard v1 zx2c4 Jason@zx2c4.com")
    h = _blake2s(h + peer_pub_bytes)

    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    ck = _kdf1(ck, eph_pub_bytes)
    h = _blake2s(h + eph_pub_bytes)

    ck, key_e = _kdf2(ck, eph_priv.exchange(peer_pub))
    enc_static = ChaCha20Poly1305(key_e).encrypt(b"\x00" * 12, client_pub_bytes, h)
    h = _blake2s(h + enc_static)

    ck, key_s = _kdf2(ck, client_priv.exchange(peer_pub))
    enc_ts = ChaCha20Poly1305(key_s).encrypt(b"\x00" * 12, _tai64n_now(), h)

    sender_idx = os.urandom(4)
    msg_no_mac = struct.pack("<BBH", 1, 0, 0) + sender_idx + eph_pub_bytes + enc_static + enc_ts
    mac1_key = _blake2s(b"mac1----" + peer_pub_bytes)
    mac1 = hashlib.blake2s(msg_no_mac, key=mac1_key, digest_size=16).digest()
    return msg_no_mac + mac1 + (b"\x00" * 16)


def probe_warp_endpoint(
    ip: str,
    port: int,
    timeout: float = 2.5,
    client_priv_b64: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Send a real WireGuard Handshake Initiation and wait for a valid 92-byte type-2 response."""
    pkt = build_wireguard_initiation(client_priv_b64=client_priv_b64)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        sock.sendto(pkt, (ip, port))
        resp, _ = sock.recvfrom(256)
        rtt = (time.perf_counter() - t0) * 1000
        if len(resp) >= 92 and resp[0] == 2:
            return {
                "ip": ip,
                "port": port,
                "endpoint": f"{ip}:{port}",
                "latency": round(rtt, 1),
                "type": "WARP UDP",
                "verified": True,
                "colo": "CF-WG",
            }
    except Exception:
        return None
    finally:
        sock.close()
    return None


def probe_cdn_tls_ip(ip: str, port: int = 443, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    """Verify a Cloudflare CDN IP via real TLS handshake and `/cdn-cgi/trace` response."""
    ctx = ssl.create_default_context()
    raw_sock = None
    tls_sock = None
    try:
        t0 = time.perf_counter()
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname="speed.cloudflare.com")
        req = b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: AetherScanner/2.0\r\nConnection: close\r\n\r\n"
        tls_sock.sendall(req)
        resp = tls_sock.recv(1024).decode("utf-8", errors="ignore")
        rtt = (time.perf_counter() - t0) * 1000
        if "200 OK" in resp or "colo=" in resp:
            colo = "CF"
            for line in resp.splitlines():
                if line.startswith("colo="):
                    colo = line.split("=", 1)[1].strip()
                    break
            return {
                "ip": ip,
                "port": port,
                "endpoint": f"{ip}:{port}",
                "latency": round(rtt, 1),
                "type": "CDN TLS",
                "verified": True,
                "colo": colo,
            }
    except Exception:
        return None
    finally:
        try:
            if tls_sock:
                tls_sock.close()
            elif raw_sock:
                raw_sock.close()
        except Exception:
            pass
    return None


def build_warp_candidates(sample_size: int = 28) -> List[Tuple[str, int]]:
    """Build deterministic core WARP endpoints plus randomized samples across Cloudflare WARP subnets."""
    core = [
        ("162.159.192.1", 2408),
        ("162.159.192.7", 2408),
        ("162.159.193.1", 2408),
        ("162.159.195.1", 2408),
        ("188.114.96.1", 2408),
        ("188.114.97.1", 2408),
        ("188.114.98.1", 2408),
        ("188.114.99.1", 2408),
        ("188.114.96.1", 500),
        ("188.114.97.1", 4500),
        ("162.159.192.1", 854),
        ("188.114.96.1", 854),
    ]
    seen = set(core)
    while len(core) < sample_size:
        prefix = random.choice(WARP_CANDIDATE_PREFIXES)
        octet = random.randint(1, 250)
        port = random.choice(WARP_PORTS)
        pair = (f"{prefix}.{octet}", port)
        if pair not in seen:
            seen.add(pair)
            core.append(pair)
    return core


def build_cdn_candidates(sample_size: int = 24) -> List[Tuple[str, int]]:
    """Build Cloudflare Anycast TLS candidate endpoints on port 443."""
    core = [
        ("104.16.132.229", 443),
        ("104.16.133.229", 443),
        ("104.17.150.1", 443),
        ("104.18.20.1", 443),
        ("104.21.30.1", 443),
        ("172.67.70.1", 443),
        ("172.67.180.1", 443),
        ("188.114.96.1", 443),
        ("188.114.97.1", 443),
        ("162.159.135.42", 443),
    ]
    seen = set(core)
    while len(core) < sample_size:
        prefix = random.choice(CDN_CANDIDATE_PREFIXES)
        octet = random.randint(2, 240)
        pair = (f"{prefix}.{octet}", 443)
        if pair not in seen:
            seen.add(pair)
            core.append(pair)
    return core


def scan_warp_endpoints(
    sample_size: int = 24,
    client_priv_b64: Optional[str] = None,
) -> List[Dict[str, Any]]:
    candidates = build_warp_candidates(sample_size=sample_size)
    results: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futures = [
            ex.submit(probe_warp_endpoint, ip, port, 2.5, client_priv_b64)
            for ip, port in candidates
        ]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)
    results.sort(key=lambda x: x["latency"])
    return results


def scan_cdn_ips(sample_size: int = 24) -> List[Dict[str, Any]]:
    candidates = build_cdn_candidates(sample_size=sample_size)
    results: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futures = [ex.submit(probe_cdn_tls_ip, ip, port) for ip, port in candidates]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)
    results.sort(key=lambda x: x["latency"])
    return results
