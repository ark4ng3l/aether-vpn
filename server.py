"""Aether VPN Hub & Manager v3.0 - Full-Stack Proxy Core, Tunnel Daemon, Chaining & Serverless Toolkit."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import secrets
import time
import urllib.parse
from contextlib import asynccontextmanager
from io import BytesIO
from typing import Any, Dict, List, Optional

import qrcode
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from aether_core.emergency import build_chain_profile, build_dnstt_profile, build_usque_profile
from aether_core.formats import detect_client_format, render_subscription
from aether_core.network import get_lan_interfaces
from aether_core.scanner import scan_cdn_ips, scan_warp_endpoints
from aether_core.storage import AetherStore, hash_pin, verify_pin
from aether_core.subscriptions import fetch_all_subscriptions, parse_proxy_uri, probe_nodes_concurrent
from aether_core.tunnel import (
    TunnelManager,
    probe_batch_real_delay,
    set_windows_system_proxy,
    test_http_proxy_204,
)
from aether_core.warp import build_warp_exports, register_warp_account

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
TOOLKIT_DIR = os.path.join(BASE_DIR, "toolkit")
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "aether.db")

TOOLKIT_CATALOG: Dict[str, Dict[str, str]] = {
    "cf_worker": {
        "title": "ورکر کلودفلر (VLESS over WebSocket)",
        "badge": "Cloudflare Workers",
        "desc": "اسکریپت سرورلس VLESS برای اجرا در Cloudflare Workers با Fallback خودکار.",
        "rel_path": os.path.join("cloudflare-worker", "worker.js"),
        "filename": "worker.js",
    },
    "cf_pages": {
        "title": "فانکشن Cloudflare Pages (مدل BPB)",
        "badge": "Cloudflare Pages",
        "desc": "پنل سابسکریپشن سرورلس روی Cloudflare Pages با پشتیبانی از Clean IP و توکن.",
        "rel_path": os.path.join("cloudflare-pages", "functions", "[[path]].js"),
        "filename": "[[path]].js",
    },
    "serv00": {
        "title": "نصب خودکار Sing-box روی هاست Serv00",
        "badge": "Serv00 / FreeBSD",
        "desc": "راه‌اندازی تک‌دستوری VLESS-WS با باز کردن پورت و Cron Keepalive روی Serv00.",
        "rel_path": os.path.join("serv00", "install_serv00.sh"),
        "filename": "install_serv00.sh",
    },
    "hf_docker": {
        "title": "داکرفایل هاگینگ‌فیس (۱۶GB رم رایگان)",
        "badge": "HuggingFace Docker",
        "desc": "ایمیج سبک Alpine + Sing-box برای اجرای دائمی روی HuggingFace Spaces.",
        "rel_path": os.path.join("huggingface", "Dockerfile"),
        "filename": "Dockerfile",
    },
    "hf_entry": {
        "title": "اسکریپت Entrypoint هاگینگ‌فیس",
        "badge": "HuggingFace Shell",
        "desc": "فایل راه‌انداز کانتینر Docker همراه با Dockerfile بالا.",
        "rel_path": os.path.join("huggingface", "entrypoint.sh"),
        "filename": "entrypoint.sh",
    },
    "gas_proxy": {
        "title": "رله پروکسی Google Apps Script",
        "badge": "Google Cloud",
        "desc": "عبور ترافیک وب از بستر سروری رسمی گوگل بدون نیاز به سرور.",
        "rel_path": os.path.join("google-apps-script", "code.gs"),
        "filename": "code.gs",
    },
}


class LoginRequest(BaseModel):
    pin: str = Field(..., min_length=4, max_length=32)


class SettingsUpdateRequest(BaseModel):
    pin: Optional[str] = Field(default=None, min_length=4, max_length=32)
    clear_pin: bool = False
    lan_auth_enabled: Optional[bool] = None
    sub_token_required: Optional[bool] = None
    rotate_sub_token: bool = False
    noise_enabled: Optional[bool] = None
    fragment_enabled: Optional[bool] = None
    fragment_length: Optional[str] = Field(default=None, max_length=20)
    fragment_interval: Optional[str] = Field(default=None, max_length=20)
    preferred_lan_ip: Optional[str] = Field(default=None, max_length=45)
    clean_cdn_ip: Optional[str] = Field(default=None, max_length=45)
    core_path: Optional[str] = Field(default=None, max_length=260)
    auto_failover: Optional[bool] = None
    auto_heal_enabled: Optional[bool] = None
    auto_heal_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    chain_warp_enabled: Optional[bool] = None


class WarpEndpointRequest(BaseModel):
    endpoint: str = Field(..., min_length=7, max_length=64)


class SubSourceRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=60)
    url: str = Field(..., min_length=10, max_length=500)


class CustomNodeRequest(BaseModel):
    uri: str = Field(..., min_length=10, max_length=4096)


class TunnelConnectRequest(BaseModel):
    target: str = Field("best", pattern="^(warp|node|best)$")
    uri: Optional[str] = Field(default=None, max_length=4096)
    chain_warp: bool = False


class SystemProxyRequest(BaseModel):
    enabled: bool


class Probe204Request(BaseModel):
    limit: int = Field(20, ge=1, le=40)


class EmergencyBuildRequest(BaseModel):
    kind: str = Field(..., pattern="^(dnstt|usque|chain)$")
    domain: str = Field("tns.example.com", max_length=120)
    pubkey: str = Field("0000000000000000000000000000000000000000000000000000000000000000", max_length=128)
    resolver: str = Field("https://dns.google/dns-query", max_length=180)
    endpoint: str = Field("162.159.197.1:443", max_length=80)
    relay_uri: Optional[str] = Field(default=None, max_length=4096)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach strict CSP and defensive security headers on all HTTP responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response


def _is_local_client(request: Request) -> bool:
    host = request.client.host if request.client else ""
    return host in ("127.0.0.1", "::1", "localhost")


def _validate_external_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="آدرس سابسکریپشن باید http یا https معتبر باشد")
    host = parsed.hostname.lower()
    if host in ("localhost", "ip6-localhost"):
        raise HTTPException(status_code=400, detail="آدرس داخلی مجاز نیست")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_private:
            raise HTTPException(status_code=400, detail="آی‌پی خصوصی یا داخلی مجاز نیست")
    except ValueError:
        pass
    return url.strip()


def _validate_ip_port(endpoint: str) -> str:
    if ":" not in endpoint:
        raise HTTPException(status_code=400, detail="فرمت اندپوینت باید IP:PORT باشد")
    ip_str, port_str = endpoint.rsplit(":", 1)
    ip_str = ip_str.strip("[] ")
    try:
        ipaddress.ip_address(ip_str)
        port = int(port_str)
    except ValueError:
        raise HTTPException(status_code=400, detail="آی‌پی یا پورت نامعتبر است")
    if not (1 <= port <= 65535):
        raise HTTPException(status_code=400, detail="پورت باید بین 1 تا 65535 باشد")
    return f"{ip_str}:{port}"


def _validate_optional_ip(ip_str: str) -> str:
    cleaned = ip_str.strip()
    if not cleaned:
        return ""
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        raise HTTPException(status_code=400, detail="فرمت آی‌پی واردشده صحیح نیست")
    return cleaned


def create_app(db_path: Optional[str] = None, enable_background_tasks: bool = True) -> FastAPI:
    """Create and configure the Aether VPN FastAPI application instance."""
    resolved_db = db_path or DEFAULT_DB_PATH
    store = AetherStore(resolved_db)
    tunnel = TunnelManager(data_dir=os.path.dirname(os.path.abspath(resolved_db)))
    os.makedirs(STATIC_DIR, exist_ok=True)

    @asynccontextmanager
    async def lifespan(app_inst: FastAPI):
        bg_task = None
        if enable_background_tasks:
            bg_task = asyncio.create_task(_background_supervisor(app_inst))
        try:
            yield
        finally:
            if bg_task:
                bg_task.cancel()
                try:
                    await bg_task
                except asyncio.CancelledError:
                    pass
            tunnel.stop(disable_system_proxy=False)

    async def _background_supervisor(app_inst: FastAPI) -> None:
        last_heal = time.time()
        while True:
            await asyncio.sleep(25)
            try:
                settings = store.get_settings()
                # 1. Auto-Failover Watchdog for running local tunnel
                if tunnel.is_running() and settings.get("auto_failover", True):
                    loop = asyncio.get_running_loop()
                    lat = await loop.run_in_executor(None, test_http_proxy_204, tunnel.proxy_port, 3.5)
                    if lat is None:
                        tunnel._fail_streak += 1
                        tunnel._logs.append(f"[Aether Watchdog] 204 health check failed ({tunnel._fail_streak}/2)")
                        if tunnel._fail_streak >= 2:
                            nodes = store.get_kv("cached_nodes", []) or []
                            active_uri = (tunnel._active_meta or {}).get("uri", "")
                            candidates = [
                                n for n in nodes
                                if n.get("alive") is True and n.get("uri") != active_uri and n.get("protocol") in ("vless", "vmess", "trojan", "ss")
                            ]
                            if candidates:
                                next_node = candidates[0]
                                tunnel._logs.append(f"[Aether Watchdog] Auto-switching to {next_node.get('remark')}")
                                warp = store.get_kv("warp_account")
                                await loop.run_in_executor(
                                    None,
                                    lambda: tunnel.start(
                                        target_kind="node",
                                        label=next_node.get("remark", "Auto-Failover"),
                                        warp=warp,
                                        node=next_node,
                                        settings=settings,
                                        chain_warp=bool(settings.get("chain_warp_enabled", False)),
                                    ),
                                )
                            tunnel._fail_streak = 0
                    else:
                        tunnel._fail_streak = 0

                # 2. Periodic Auto-Heal Subscription Refresh
                interval_sec = int(settings.get("auto_heal_minutes", 30)) * 60
                if settings.get("auto_heal_enabled") and (time.time() - last_heal >= interval_sec):
                    last_heal = time.time()
                    loop = asyncio.get_running_loop()
                    sources = store.list_sub_sources()
                    custom_nodes = store.list_custom_nodes()
                    fetched = await loop.run_in_executor(None, fetch_all_subscriptions, sources, custom_nodes)
                    nodes = fetched.get("nodes", [])
                    if nodes:
                        probed = await loop.run_in_executor(
                            None,
                            probe_batch_real_delay,
                            nodes,
                            settings.get("core_path", ""),
                            settings.get("clean_cdn_ip", ""),
                            20,
                        )
                        store.set_kv("cached_nodes", probed)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

    app = FastAPI(
        title="Aether VPN Hub & Manager",
        version="3.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.tunnel = tunnel
    app.state.last_warp_gen = 0.0

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "User-Agent", "Accept", "X-Aether-Pin"],
    )

    def _is_authenticated(request: Request) -> bool:
        settings = store.get_settings()
        has_pin = bool(settings.get("pin_hash"))
        if not has_pin:
            return True
        if not settings.get("lan_auth_enabled", False):
            return True
        if _is_local_client(request):
            return True
        session_cookie = request.cookies.get("aether_session")
        if store.validate_session(session_cookie):
            return True
        pin_hdr = request.headers.get("X-Aether-Pin", "")
        if pin_hdr and verify_pin(pin_hdr, settings["pin_hash"]):
            return True
        return False

    def require_auth(request: Request) -> None:
        if not _is_authenticated(request):
            raise HTTPException(status_code=401, detail="احراز هویت با پین امنیتی الزامی است")

    @app.get("/api/status")
    def get_status(request: Request):
        settings = store.get_settings()
        has_pin = bool(settings.get("pin_hash"))
        auth_active = has_pin and bool(settings.get("lan_auth_enabled")) and not _is_local_client(request)
        authed = _is_authenticated(request)

        if not authed:
            return {
                "status": "locked",
                "app_name": "Aether VPN Hub & Manager",
                "version": "3.0.0",
                "auth_required": True,
                "is_authenticated": False,
            }

        net_info = get_lan_interfaces(settings.get("preferred_lan_ip", ""))
        lan_ip = net_info["recommended"]
        sub_token = settings.get("sub_token", "")
        token_qs = f"?token={sub_token}" if settings.get("sub_token_required") and sub_token else ""

        warp = store.get_kv("warp_account")
        nodes = store.get_kv("cached_nodes", []) or []
        alive_count = sum(1 for n in nodes if n.get("alive") is True)
        tunnel_status = tunnel.get_status(settings.get("core_path", ""), include_stats=False)

        return {
            "status": "online",
            "app_name": "Aether VPN Hub & Manager",
            "version": "3.0.0",
            "auth_required": auth_active,
            "is_authenticated": True,
            "has_pin": has_pin,
            "lan_ip": lan_ip,
            "interfaces": net_info["interfaces"],
            "port": 3101,
            "sub_url": f"http://{lan_ip}:3101/api/sub{token_qs}",
            "sub_token": sub_token,
            "has_warp": warp is not None,
            "warp_endpoint": warp.get("endpoint") if warp else None,
            "cached_configs_count": len(nodes),
            "alive_configs_count": alive_count,
            "tunnel": tunnel_status,
            "settings": {
                "lan_auth_enabled": bool(settings.get("lan_auth_enabled")),
                "sub_token_required": bool(settings.get("sub_token_required")),
                "noise_enabled": bool(settings.get("noise_enabled", True)),
                "fragment_enabled": bool(settings.get("fragment_enabled", True)),
                "fragment_length": settings.get("fragment_length", "10-20"),
                "fragment_interval": settings.get("fragment_interval", "10-20"),
                "preferred_lan_ip": settings.get("preferred_lan_ip", ""),
                "clean_cdn_ip": settings.get("clean_cdn_ip", ""),
                "core_path": settings.get("core_path", ""),
                "auto_failover": bool(settings.get("auto_failover", True)),
                "auto_heal_enabled": bool(settings.get("auto_heal_enabled", False)),
                "auto_heal_minutes": int(settings.get("auto_heal_minutes", 30)),
                "chain_warp_enabled": bool(settings.get("chain_warp_enabled", False)),
            },
        }

    @app.post("/api/auth/login")
    def login(body: LoginRequest, response: Response):
        settings = store.get_settings()
        stored_hash = settings.get("pin_hash", "")
        if not stored_hash or not verify_pin(body.pin, stored_hash):
            raise HTTPException(status_code=401, detail="پین واردشده نادرست است")
        token = store.create_session()
        response.set_cookie(
            key="aether_session",
            value=token,
            httponly=True,
            samesite="lax",
            max_age=86400,
        )
        return {"success": True}

    @app.post("/api/auth/logout")
    def logout(response: Response):
        response.delete_cookie("aether_session")
        return {"success": True}

    @app.post("/api/settings", dependencies=[Depends(require_auth)])
    def update_settings(body: SettingsUpdateRequest):
        updates: Dict[str, Any] = {}
        if body.clear_pin:
            updates["pin_hash"] = ""
            updates["lan_auth_enabled"] = False
        elif body.pin is not None:
            updates["pin_hash"] = hash_pin(body.pin)
        if body.lan_auth_enabled is not None:
            updates["lan_auth_enabled"] = body.lan_auth_enabled
        if body.sub_token_required is not None:
            updates["sub_token_required"] = body.sub_token_required
        if body.rotate_sub_token:
            updates["sub_token"] = secrets.token_urlsafe(12)
        if body.noise_enabled is not None:
            updates["noise_enabled"] = body.noise_enabled
        if body.fragment_enabled is not None:
            updates["fragment_enabled"] = body.fragment_enabled
        if body.fragment_length is not None:
            updates["fragment_length"] = body.fragment_length.strip() or "10-20"
        if body.fragment_interval is not None:
            updates["fragment_interval"] = body.fragment_interval.strip() or "10-20"
        if body.preferred_lan_ip is not None:
            updates["preferred_lan_ip"] = _validate_optional_ip(body.preferred_lan_ip)
        if body.clean_cdn_ip is not None:
            updates["clean_cdn_ip"] = _validate_optional_ip(body.clean_cdn_ip)
        if body.core_path is not None:
            cp = body.core_path.strip()
            if cp and not os.path.isfile(cp):
                raise HTTPException(status_code=400, detail="مسیر فایل اجرایی هسته روی سیستم یافت نشد")
            updates["core_path"] = cp
        if body.auto_failover is not None:
            updates["auto_failover"] = body.auto_failover
        if body.auto_heal_enabled is not None:
            updates["auto_heal_enabled"] = body.auto_heal_enabled
        if body.auto_heal_minutes is not None:
            updates["auto_heal_minutes"] = body.auto_heal_minutes
        if body.chain_warp_enabled is not None:
            updates["chain_warp_enabled"] = body.chain_warp_enabled

        new_settings = store.update_settings(updates)
        warp = store.get_kv("warp_account")
        if warp and body.noise_enabled is not None:
            rebuilt = build_warp_exports(warp, noise_enabled=bool(new_settings.get("noise_enabled", True)))
            store.set_kv("warp_account", rebuilt)

        return {"success": True, "sub_token": new_settings.get("sub_token")}

    # --- Tunnel Control Endpoints ---
    @app.get("/api/tunnel/status", dependencies=[Depends(require_auth)])
    def get_tunnel_status(stats: bool = Query(True)):
        settings = store.get_settings()
        return {"success": True, "tunnel": tunnel.get_status(settings.get("core_path", ""), include_stats=stats)}

    @app.post("/api/tunnel/connect", dependencies=[Depends(require_auth)])
    def connect_tunnel(body: TunnelConnectRequest):
        settings = store.get_settings()
        warp = store.get_kv("warp_account")
        chain = bool(body.chain_warp or settings.get("chain_warp_enabled", False))
        target_node: Optional[Dict[str, Any]] = None
        label = "Aether Tunnel"

        if body.target == "warp":
            if not warp:
                try:
                    warp = register_warp_account(noise_enabled=bool(settings.get("noise_enabled", True)))
                    store.set_kv("warp_account", warp)
                except Exception:
                    raise HTTPException(status_code=502, detail="خطا در ثبت اکانت WARP")
            label = f"WARP ({warp.get('endpoint')})"
            chain = False
        elif body.target == "node" and body.uri:
            target_node = parse_proxy_uri(body.uri)
            if not target_node:
                raise HTTPException(status_code=400, detail="فرمت کانفیگ نامعتبر است")
            label = target_node.get("remark", "Custom Node")
        else:
            # target == "best"
            nodes = store.get_kv("cached_nodes", []) or []
            alive_xray = [
                n for n in nodes
                if n.get("alive") is True and n.get("protocol") in ("vless", "vmess", "trojan", "ss")
            ]
            if alive_xray:
                target_node = alive_xray[0]
                label = f"{target_node.get('remark')} ({target_node.get('latency')}ms)"
            elif warp:
                body.target = "warp"
                label = f"WARP ({warp.get('endpoint')})"
                chain = False
            else:
                raise HTTPException(status_code=400, detail="ابتدا اکانت WARP بسازید یا لیست سرورها را تست کنید")

        if chain and not warp:
            try:
                warp = register_warp_account(noise_enabled=bool(settings.get("noise_enabled", True)))
                store.set_kv("warp_account", warp)
            except Exception:
                raise HTTPException(status_code=502, detail="برای زنجیره WARP ساخت اکانت با خطا مواجه شد")

        try:
            st = tunnel.start(
                target_kind=body.target,
                label=label,
                warp=warp,
                node=target_node,
                settings=settings,
                chain_warp=chain,
            )
            return {"success": True, "tunnel": st}
        except RuntimeError as err:
            raise HTTPException(status_code=500, detail=str(err))

    @app.post("/api/tunnel/disconnect", dependencies=[Depends(require_auth)])
    def disconnect_tunnel():
        st = tunnel.stop(disable_system_proxy=True)
        return {"success": True, "tunnel": st}

    @app.post("/api/tunnel/system-proxy", dependencies=[Depends(require_auth)])
    def toggle_system_proxy(body: SystemProxyRequest):
        if body.enabled and not tunnel.is_running():
            raise HTTPException(status_code=400, detail="ابتدا تونل VPN را روشن (Connect) کنید")
        ok = set_windows_system_proxy(body.enabled, tunnel.proxy_port)
        if not ok:
            raise HTTPException(status_code=500, detail="تنظیم System Proxy ویندوز ناموفق بود")
        return {"success": True, "system_proxy_enabled": body.enabled}

    @app.get("/api/tunnel/test204", dependencies=[Depends(require_auth)])
    def test_tunnel_204():
        if not tunnel.is_running():
            return {"success": False, "error": "تونل خاموش است"}
        lat = test_http_proxy_204(tunnel.proxy_port, timeout=4.5)
        if lat is None:
            return {"success": False, "error": "عدم دریافت پاسخ 204 از طریق تونل"}
        return {"success": True, "latency_ms": lat}

    # --- WARP Endpoints ---
    @app.get("/api/warp/current", dependencies=[Depends(require_auth)])
    def get_current_warp():
        return {"success": True, "data": store.get_kv("warp_account")}

    @app.post("/api/warp/generate", dependencies=[Depends(require_auth)])
    def generate_warp():
        now = time.time()
        existing = store.get_kv("warp_account")
        if now - app.state.last_warp_gen < 10 and existing is not None:
            return {"success": True, "cached": True, "data": existing, "message": "نرخ درخواست محدود شد؛ استفاده از اکانت کش‌شده"}

        settings = store.get_settings()
        noise_enabled = bool(settings.get("noise_enabled", True))
        warp_endpoints = store.get_kv("warp_endpoints", []) or []
        best_endpoint = warp_endpoints[0]["endpoint"] if warp_endpoints else "188.114.96.1:2408"

        try:
            account = register_warp_account(best_endpoint=best_endpoint, noise_enabled=noise_enabled)
            store.set_kv("warp_account", account)
            app.state.last_warp_gen = now
            return {"success": True, "data": account}
        except Exception:
            return {"success": False, "error": "خطا در اتصال به API کلودفلر. از اتصال اینترنت مطمئن شوید."}

    @app.post("/api/warp/endpoint", dependencies=[Depends(require_auth)])
    def update_warp_ep(body: WarpEndpointRequest):
        endpoint = _validate_ip_port(body.endpoint)
        warp = store.get_kv("warp_account")
        if not warp:
            raise HTTPException(status_code=404, detail="ابتدا یک اکانت WARP بسازید")
        settings = store.get_settings()
        warp["endpoint"] = endpoint
        updated = build_warp_exports(warp, noise_enabled=bool(settings.get("noise_enabled", True)))
        store.set_kv("warp_account", updated)
        return {"success": True, "data": updated}

    @app.get("/api/warp/download", dependencies=[Depends(require_auth)])
    def download_warp_conf(kind: str = Query("wireguard", pattern="^(wireguard|amnezia)$")):
        warp = store.get_kv("warp_account")
        if not warp:
            raise HTTPException(status_code=404, detail="اکانت WARP یافت نشد")
        content = warp["amnezia_conf"] if kind == "amnezia" else warp["conf"]
        filename = "aether-amneziawg.conf" if kind == "amnezia" else "aether-warp.conf"
        return PlainTextResponse(
            content=content,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # --- Scanners ---
    @app.get("/api/scan-clean-ip", dependencies=[Depends(require_auth)])
    @app.get("/api/scan", dependencies=[Depends(require_auth)])
    def scan_endpoints(mode: str = Query("warp", pattern="^(warp|cdn)$")):
        if mode == "warp":
            warp = store.get_kv("warp_account")
            if not warp:
                try:
                    settings = store.get_settings()
                    warp = register_warp_account(noise_enabled=bool(settings.get("noise_enabled", True)))
                    store.set_kv("warp_account", warp)
                except Exception:
                    warp = None
            priv_b64 = warp["private_key"] if warp else None
            results = scan_warp_endpoints(client_priv_b64=priv_b64)
            store.set_kv("warp_endpoints", results)
        else:
            results = scan_cdn_ips()
            store.set_kv("cdn_clean_ips", results)
        return {"success": True, "mode": mode, "count": len(results), "results": results}

    # --- Nodes & Batch 204 Real Probing ---
    @app.get("/api/subs/nodes", dependencies=[Depends(require_auth)])
    def get_nodes(
        refresh: bool = Query(False),
        probe: bool = Query(False),
        limit: int = Query(80, ge=1, le=200),
    ):
        cached = store.get_kv("cached_nodes", []) or []
        errors: List[str] = []

        if refresh or not cached:
            sources = store.list_sub_sources()
            custom_nodes = store.list_custom_nodes()
            fetched = fetch_all_subscriptions(sources, custom_nodes)
            cached = fetched["nodes"]
            errors = fetched["errors"]
            store.set_kv("cached_nodes", cached)

        if probe and cached:
            cached = probe_nodes_concurrent(cached, max_test=min(limit, 80))
            store.set_kv("cached_nodes", cached)

        alive_count = sum(1 for n in cached if n.get("alive") is True)
        return {
            "success": True,
            "total": len(cached),
            "alive_count": alive_count,
            "errors": errors,
            "nodes": cached[:limit],
        }

    @app.post("/api/subs/probe204", dependencies=[Depends(require_auth)])
    def probe_nodes_204(body: Probe204Request):
        settings = store.get_settings()
        cached = store.get_kv("cached_nodes", []) or []
        if not cached:
            sources = store.list_sub_sources()
            custom_nodes = store.list_custom_nodes()
            cached = fetch_all_subscriptions(sources, custom_nodes)["nodes"]

        updated = probe_batch_real_delay(
            cached,
            custom_xray_path=settings.get("core_path", ""),
            clean_cdn_ip=settings.get("clean_cdn_ip", ""),
            max_test=body.limit,
        )
        store.set_kv("cached_nodes", updated)
        alive_count = sum(1 for n in updated if n.get("alive") is True)
        return {
            "success": True,
            "total": len(updated),
            "alive_count": alive_count,
            "nodes": updated[:80],
        }

    @app.get("/api/subs/sources", dependencies=[Depends(require_auth)])
    def list_sources():
        return {"success": True, "sources": store.list_sub_sources()}

    @app.post("/api/subs/sources", dependencies=[Depends(require_auth)])
    def add_source(body: SubSourceRequest):
        safe_url = _validate_external_url(body.url)
        try:
            item = store.add_sub_source(body.name.strip(), safe_url)
            return {"success": True, "source": item}
        except Exception:
            raise HTTPException(status_code=400, detail="این آدرس سابسکریپشن از قبل وجود دارد")

    @app.post("/api/subs/sources/{source_id}/toggle", dependencies=[Depends(require_auth)])
    def toggle_source(source_id: int, enabled: bool = Query(...)):
        if not store.toggle_sub_source(source_id, enabled):
            raise HTTPException(status_code=404, detail="منبع یافت نشد")
        return {"success": True}

    @app.delete("/api/subs/sources/{source_id}", dependencies=[Depends(require_auth)])
    def delete_source(source_id: int):
        if not store.delete_sub_source(source_id):
            raise HTTPException(status_code=400, detail="امکان حذف منابع پیش‌فرض یا ناموجود نیست")
        return {"success": True}

    @app.get("/api/custom-nodes", dependencies=[Depends(require_auth)])
    def list_custom():
        return {"success": True, "nodes": store.list_custom_nodes()}

    @app.post("/api/custom-nodes", dependencies=[Depends(require_auth)])
    def add_custom(body: CustomNodeRequest):
        parsed = parse_proxy_uri(body.uri)
        if not parsed:
            raise HTTPException(status_code=400, detail="فرمت کانفیگ پشتیبانی نمی‌شود")
        try:
            row = store.add_custom_node(parsed["remark"], parsed["uri"], parsed["protocol"])
            store.set_kv("cached_nodes", [])
            return {"success": True, "node": row}
        except Exception:
            raise HTTPException(status_code=400, detail="این کانفیگ قبلاً اضافه شده است")

    @app.delete("/api/custom-nodes/{node_id}", dependencies=[Depends(require_auth)])
    def delete_custom(node_id: int):
        if not store.delete_custom_node(node_id):
            raise HTTPException(status_code=404, detail="کانفیگ یافت نشد")
        store.set_kv("cached_nodes", [])
        return {"success": True}

    # --- Emergency Blackout & Chain Proxy Builders ---
    @app.get("/api/emergency/configs", dependencies=[Depends(require_auth)])
    def get_emergency_defaults():
        warp = store.get_kv("warp_account")
        nodes = store.get_kv("cached_nodes", []) or []
        settings = store.get_settings()
        relay = next((n for n in nodes if n.get("protocol") in ("vless", "trojan", "vmess")), None)
        return {
            "success": True,
            "dnstt": build_dnstt_profile(),
            "usque": build_usque_profile(),
            "chain": build_chain_profile(warp, relay, settings),
        }

    @app.post("/api/emergency/build", dependencies=[Depends(require_auth)])
    def build_emergency(body: EmergencyBuildRequest):
        if body.kind == "dnstt":
            return {"success": True, "result": build_dnstt_profile(body.domain, body.pubkey, body.resolver)}
        if body.kind == "usque":
            return {"success": True, "result": build_usque_profile(body.endpoint)}
        warp = store.get_kv("warp_account")
        settings = store.get_settings()
        relay = parse_proxy_uri(body.relay_uri) if body.relay_uri else None
        if not relay:
            nodes = store.get_kv("cached_nodes", []) or []
            relay = next((n for n in nodes if n.get("protocol") in ("vless", "trojan", "vmess")), None)
        return {"success": True, "result": build_chain_profile(warp, relay, settings)}

    # --- Toolkit Catalog ---
    @app.get("/api/toolkit", dependencies=[Depends(require_auth)])
    def list_toolkit():
        items = [
            {
                "key": key,
                "title": meta["title"],
                "badge": meta["badge"],
                "desc": meta["desc"],
                "filename": meta["filename"],
            }
            for key, meta in TOOLKIT_CATALOG.items()
        ]
        return {"success": True, "items": items}

    @app.get("/api/toolkit/{key}/content", dependencies=[Depends(require_auth)])
    def get_toolkit_content(key: str):
        meta = TOOLKIT_CATALOG.get(key)
        if not meta:
            raise HTTPException(status_code=404, detail="اسکریپت یافت نشد")
        file_path = os.path.join(TOOLKIT_DIR, meta["rel_path"])
        if not os.path.isfile(file_path):
            raise HTTPException(status_code=404, detail="فایل روی دیسک یافت نشد")
        with open(file_path, "r", encoding="utf-8") as fh:
            return {"success": True, "key": key, "filename": meta["filename"], "content": fh.read()}

    @app.get("/api/toolkit/{key}/download", dependencies=[Depends(require_auth)])
    def download_toolkit_file(key: str):
        meta = TOOLKIT_CATALOG.get(key)
        if not meta:
            raise HTTPException(status_code=404, detail="اسکریپت یافت نشد")
        file_path = os.path.join(TOOLKIT_DIR, meta["rel_path"])
        if not os.path.isfile(file_path):
            raise HTTPException(status_code=404, detail="فایل یافت نشد")
        with open(file_path, "r", encoding="utf-8") as fh:
            return PlainTextResponse(
                content=fh.read(),
                headers={"Content-Disposition": f'attachment; filename="{meta["filename"]}"'},
            )

    @app.get("/api/qr", dependencies=[Depends(require_auth)])
    def get_qr(text: str = Query(..., max_length=2048)):
        try:
            img = qrcode.make(text)
            buf = BytesIO()
            img.save(buf, format="PNG")
            buf.seek(0)
            return Response(
                content=buf.getvalue(),
                media_type="image/png",
                headers={"Cache-Control": "public, max-age=3600"},
            )
        except Exception:
            raise HTTPException(status_code=400, detail="خطا در تولید بارکد QR")

    @app.get("/api/sub")
    def serve_subscription(
        request: Request,
        format: str = Query("auto", pattern="^(auto|base64|raw|clash|singbox|xray|xray-chain)$"),
        token: str = Query("", max_length=128),
    ):
        settings = store.get_settings()
        if settings.get("sub_token_required"):
            expected = settings.get("sub_token", "")
            if not expected or not secrets.compare_digest(token, expected):
                raise HTTPException(status_code=401, detail="توکن سابسکریپشن نامعتبر است")

        warp = store.get_kv("warp_account")
        nodes = store.get_kv("cached_nodes", []) or []
        if not nodes:
            sources = store.list_sub_sources()
            custom_nodes = store.list_custom_nodes()
            fetched = fetch_all_subscriptions(sources, custom_nodes)
            nodes = fetched["nodes"]
            store.set_kv("cached_nodes", nodes)

        resolved_fmt = detect_client_format(request.headers.get("User-Agent", ""), format)
        rendered = render_subscription(resolved_fmt, warp, nodes, settings)

        headers = {
            "Subscription-Userinfo": "upload=0; download=0; total=1073741824000; expire=2546249531",
            "Profile-Title": "base64:" + base64.b64encode("Aether VPN Hub".encode("utf-8")).decode("utf-8"),
            "Profile-Update-Interval": "2",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        }
        return Response(content=rendered["content"], media_type=rendered["media_type"], headers=headers)

    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
    return app


app = create_app()

if __name__ == "__main__":
    print("[*] Starting Hardened Aether VPN Hub v3.0 on port 3101...")
    uvicorn.run("server:app", host="0.0.0.0", port=3101, reload=False)
