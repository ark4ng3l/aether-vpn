"""Desktop core tunnel lifecycle manager, live traffic stats, Windows System Proxy, and batch HTTP 204 prober."""

from __future__ import annotations

import collections
import concurrent.futures
import json
import os
import platform
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from typing import Any, Deque, Dict, List, Optional

from aether_core.xray_config import (
    build_batch_probe_config,
    build_xray_runtime_config,
    find_core_binaries,
)

TEST_204_URL = "https://www.gstatic.com/generate_204"


def _find_free_ephemeral_ports(count: int) -> List[int]:
    """Reserve and release `count` free loopback TCP ports for short-lived batch probing."""
    sockets: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


def set_windows_system_proxy(enable: bool, proxy_port: int = 8083) -> bool:
    """Safely toggle Windows user Internet Settings HTTP proxy."""
    if platform.system().lower() != "windows":
        return False
    try:
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
            if enable:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{proxy_port}")
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.*;10.*;192.168.*;<local>")
            else:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        return True
    except Exception:
        return False


def get_windows_system_proxy_state() -> bool:
    if platform.system().lower() != "windows":
        return False
    try:
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "ProxyEnable")
            return bool(val == 1)
    except Exception:
        return False


def test_http_proxy_204(port: int, timeout: float = 4.0) -> Optional[float]:
    """Measure real end-to-end HTTP 204 latency through a local HTTP/Mixed proxy port."""
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    req = urllib.request.Request(TEST_204_URL, headers={"User-Agent": "AetherVPN/3.0"})
    try:
        t0 = time.perf_counter()
        with opener.open(req, timeout=timeout) as resp:
            if resp.status in (200, 204):
                return round((time.perf_counter() - t0) * 1000, 1)
    except Exception:
        return None
    return None


def probe_batch_real_delay(
    nodes: List[Dict[str, Any]],
    custom_xray_path: str = "",
    clean_cdn_ip: str = "",
    max_test: int = 20,
) -> List[Dict[str, Any]]:
    """Run genuine HTTP 204 tests through a single transient Xray-core process across candidate nodes."""
    binaries = find_core_binaries(custom_xray_path)
    xray_bin = binaries.get("xray")
    if not xray_bin or not nodes:
        return nodes

    # Filter to protocols supported by Xray batch prober
    test_candidates = [n for n in nodes if n.get("protocol") in ("vless", "vmess", "trojan", "ss")][:max_test]
    other_nodes = [n for n in nodes if n not in test_candidates]
    if not test_candidates:
        return nodes

    ports = _find_free_ephemeral_ports(len(test_candidates))
    probe_cfg = build_batch_probe_config(test_candidates, ports, clean_cdn_ip=clean_cdn_ip)
    if not probe_cfg["inbounds"]:
        return nodes

    in_tag_to_port = {ib["tag"]: ib["port"] for ib in probe_cfg["inbounds"]}

    tmp_file = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    proc = None
    try:
        json.dump(probe_cfg, tmp_file)
        tmp_file.close()

        creation_flags = subprocess.CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0
        # Pre-validate batch config and strip any individual malformed outbound so 1 bad node never breaks the batch
        import re as _re
        for _ in range(len(in_tag_to_port)):
            chk = subprocess.run(
                [xray_bin, "run", "-test", "-c", tmp_file.name],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=creation_flags,
            )
            if chk.returncode == 0:
                break
            m = _re.search(r"probe-out-(\d+)", (chk.stdout or "") + (chk.stderr or ""))
            if not m:
                break
            bad_idx = m.group(1)
            bad_in, bad_out = f"probe-in-{bad_idx}", f"probe-out-{bad_idx}"
            probe_cfg["inbounds"] = [ib for ib in probe_cfg["inbounds"] if ib["tag"] != bad_in]
            probe_cfg["outbounds"] = [ob for ob in probe_cfg["outbounds"] if ob["tag"] != bad_out]
            probe_cfg["routing"]["rules"] = [rl for rl in probe_cfg["routing"]["rules"] if rl.get("outboundTag") != bad_out]
            in_tag_to_port.pop(bad_in, None)
            with open(tmp_file.name, "w", encoding="utf-8") as wf:
                json.dump(probe_cfg, wf)

        if not in_tag_to_port:
            return nodes

        proc = subprocess.Popen(
            [xray_bin, "run", "-c", tmp_file.name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )
        # Wait up to 2s until the first probe inbound port accepts TCP connections
        first_port = next(iter(in_tag_to_port.values()))
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", first_port), timeout=0.15):
                    break
            except OSError:
                time.sleep(0.08)

        port_latencies: Dict[int, Optional[float]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
            future_map = {
                ex.submit(test_http_proxy_204, port, 4.5): port
                for port in in_tag_to_port.values()
            }
            for fut in concurrent.futures.as_completed(future_map):
                p = future_map[fut]
                try:
                    port_latencies[p] = fut.result()
                except Exception:
                    port_latencies[p] = None

        updated: List[Dict[str, Any]] = []
        for idx, node in enumerate(test_candidates):
            in_tag = f"probe-in-{idx}"
            if in_tag in in_tag_to_port:
                lat = port_latencies.get(in_tag_to_port[in_tag])
                updated.append({
                    **node,
                    "alive": lat is not None,
                    "latency": lat,
                    "probe_method": "xray-204",
                })
            else:
                updated.append(node)

        alive = sorted([n for n in updated if n.get("alive")], key=lambda x: x.get("latency") or 99999.0)
        dead = [n for n in updated if not n.get("alive")]
        # Clear stale probe status on untested tail so fresh 204 results take clear priority
        untested = [{**n, "alive": None, "latency": None} for n in other_nodes]
        return alive + untested + dead
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            os.unlink(tmp_file.name)
        except OSError:
            pass


class TunnelManager:
    """Manages the running local Xray tunnel daemon, logs, stats, and auto-failover state."""

    def __init__(self, data_dir: str, proxy_port: int = 8083, stats_port: int = 8084):
        self.data_dir = data_dir
        self.proxy_port = proxy_port
        self.stats_port = stats_port
        os.makedirs(self.data_dir, exist_ok=True)
        self.runtime_config_path = os.path.join(self.data_dir, "runtime_xray.json")

        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._logs: Deque[str] = collections.deque(maxlen=250)
        self._active_meta: Dict[str, Any] = {}
        self._started_at: float = 0.0
        self._last_uplink: int = 0
        self._last_downlink: int = 0
        self._last_stats_time: float = 0.0
        self._fail_streak: int = 0

    def _reader_thread(self, stream) -> None:
        try:
            for line in iter(stream.readline, ""):
                cleaned = line.strip()
                if cleaned:
                    self._logs.append(cleaned)
        except Exception:
            pass

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(
        self,
        target_kind: str,
        label: str,
        warp: Optional[Dict[str, Any]] = None,
        node: Optional[Dict[str, Any]] = None,
        settings: Optional[Dict[str, Any]] = None,
        chain_warp: bool = False,
    ) -> Dict[str, Any]:
        binaries = find_core_binaries((settings or {}).get("core_path", ""))
        xray_bin = binaries.get("xray")
        if not xray_bin:
            raise RuntimeError("فایل اجرایی xray.exe روی سیستم یافت نشد. مسیر هسته را در تنظیمات مشخص کنید.")

        config_obj = build_xray_runtime_config(
            target_kind=target_kind,
            warp=warp,
            node=node,
            proxy_port=self.proxy_port,
            stats_port=self.stats_port,
            settings=settings,
            chain_warp=chain_warp,
        )
        # Drop null keys (e.g., api if disabled)
        clean_cfg = {k: v for k, v in config_obj.items() if v is not None}

        with self._lock:
            self._stop_unlocked()
            with open(self.runtime_config_path, "w", encoding="utf-8") as fh:
                json.dump(clean_cfg, fh, indent=2, ensure_ascii=False)

            self._logs.clear()
            self._logs.append(f"[Aether] Starting Xray tunnel: {label} (chain={chain_warp}) on 127.0.0.1:{self.proxy_port}")

            creation_flags = subprocess.CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0
            self._proc = subprocess.Popen(
                [xray_bin, "run", "-c", self.runtime_config_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
            )
            t = threading.Thread(target=self._reader_thread, args=(self._proc.stdout,), daemon=True)
            t.start()

            self._started_at = time.time()
            self._last_uplink = 0
            self._last_downlink = 0
            self._last_stats_time = time.time()
            self._fail_streak = 0
            self._active_meta = {
                "target_kind": target_kind,
                "label": label,
                "chain_warp": chain_warp,
                "uri": node.get("uri") if node else (warp.get("uri") if warp else ""),
                "pid": self._proc.pid,
            }

        # Confirm process stays alive past startup
        time.sleep(0.45)
        if not self.is_running():
            tail = " | ".join(list(self._logs)[-5:])
            raise RuntimeError(f"هسته Xray متوقف شد: {tail or 'خطای پیکربندی'}")

        return self.get_status(custom_xray_path=(settings or {}).get("core_path", ""))

    def _stop_unlocked(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        self._active_meta = {}
        self._started_at = 0.0

    def stop(self, disable_system_proxy: bool = True) -> Dict[str, Any]:
        with self._lock:
            self._stop_unlocked()
            self._logs.append("[Aether] Tunnel stopped.")
        if disable_system_proxy:
            set_windows_system_proxy(False, self.proxy_port)
        return self.get_status()

    def query_stats(self, custom_xray_path: str = "") -> Dict[str, Any]:
        if not self.is_running():
            return {"uplink": 0, "downlink": 0, "up_kbps": 0.0, "down_kbps": 0.0}
        binaries = find_core_binaries(custom_xray_path)
        xray_bin = binaries.get("xray")
        if not xray_bin:
            return {"uplink": self._last_uplink, "downlink": self._last_downlink, "up_kbps": 0.0, "down_kbps": 0.0}

        try:
            creation_flags = subprocess.CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0
            proc = subprocess.run(
                [xray_bin, "api", "statsquery", f"--server=127.0.0.1:{self.stats_port}"],
                capture_output=True,
                text=True,
                timeout=2,
                creationflags=creation_flags,
            )
            if proc.returncode != 0:
                return {"uplink": self._last_uplink, "downlink": self._last_downlink, "up_kbps": 0.0, "down_kbps": 0.0}

            data = json.loads(proc.stdout or "{}")
            up_total = 0
            down_total = 0
            for item in data.get("stat", []):
                name = item.get("name", "")
                val = int(item.get("value", 0) or 0)
                if "outbound>>>proxy>>>traffic>>>uplink" in name:
                    up_total = val
                elif "outbound>>>proxy>>>traffic>>>downlink" in name:
                    down_total = val

            now = time.time()
            dt = max(now - self._last_stats_time, 0.5)
            up_kbps = round(max(up_total - self._last_uplink, 0) / 1024 / dt, 1)
            down_kbps = round(max(down_total - self._last_downlink, 0) / 1024 / dt, 1)
            self._last_uplink = up_total
            self._last_downlink = down_total
            self._last_stats_time = now
            return {
                "uplink": up_total,
                "downlink": down_total,
                "up_kbps": up_kbps,
                "down_kbps": down_kbps,
            }
        except Exception:
            return {"uplink": self._last_uplink, "downlink": self._last_downlink, "up_kbps": 0.0, "down_kbps": 0.0}

    def get_status(self, custom_xray_path: str = "", include_stats: bool = False) -> Dict[str, Any]:
        binaries = find_core_binaries(custom_xray_path)
        running = self.is_running()
        stats = self.query_stats(custom_xray_path) if (running and include_stats) else {
            "uplink": self._last_uplink,
            "downlink": self._last_downlink,
            "up_kbps": 0.0,
            "down_kbps": 0.0,
        }
        return {
            "running": running,
            "proxy_port": self.proxy_port,
            "stats_port": self.stats_port,
            "socks_url": f"socks5://127.0.0.1:{self.proxy_port}",
            "http_url": f"http://127.0.0.1:{self.proxy_port}",
            "system_proxy_enabled": get_windows_system_proxy_state(),
            "uptime_sec": int(time.time() - self._started_at) if running and self._started_at else 0,
            "active": self._active_meta if running else None,
            "stats": stats,
            "logs": list(self._logs)[-60:],
            "cores": {"xray": binaries["xray"], "sing_box": binaries["sing_box"]},
        }
