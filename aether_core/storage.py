"""Thread-safe SQLite persistence and security state management for Aether VPN."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

DEFAULT_SUB_SOURCES = [
    (
        "barry-far | VLESS",
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt",
        1,
    ),
    (
        "barry-far | Sub1 Mix",
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
        1,
    ),
    (
        "MatinGhanbari | All Subs",
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
        0,
    ),
]

DEFAULT_SETTINGS: Dict[str, Any] = {
    "pin_hash": "",
    "lan_auth_enabled": False,
    "sub_token": "",
    "sub_token_required": False,
    "noise_enabled": True,
    "fragment_enabled": True,
    "fragment_length": "10-20",
    "fragment_interval": "10-20",
    "preferred_lan_ip": "",
    "clean_cdn_ip": "",
    "core_path": "",
    "auto_failover": True,
    "auto_heal_enabled": False,
    "auto_heal_minutes": 30,
    "chain_warp_enabled": False,
}


def hash_pin(pin: str, salt: Optional[str] = None) -> str:
    """Hash an admin PIN using PBKDF2-HMAC-SHA256 with a random salt."""
    if not salt:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_pin(pin: str, stored_hash: str) -> bool:
    """Verify a candidate PIN against a stored PBKDF2 salt$hash string."""
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, expected = stored_hash.split("$", 1)
    candidate = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(candidate, expected)


class AetherStore:
    """Persistent SQLite storage for Aether VPN settings, keys, nodes, and caches."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS kv_store (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sub_sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS custom_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    remark TEXT NOT NULL,
                    uri TEXT NOT NULL UNIQUE,
                    protocol TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                )
                """
            )
            now = time.time()
            for name, url, enabled in DEFAULT_SUB_SOURCES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO sub_sources (name, url, enabled, is_builtin, created_at)
                    VALUES (?, ?, ?, 1, ?)
                    """,
                    (name, url, enabled, now),
                )
            conn.commit()

        # Ensure initial settings and persistent subscription token exist
        settings = self.get_kv("settings")
        if settings is None:
            initial = dict(DEFAULT_SETTINGS)
            initial["sub_token"] = secrets.token_urlsafe(12)
            self.set_kv("settings", initial)
        elif not settings.get("sub_token"):
            settings["sub_token"] = secrets.token_urlsafe(12)
            self.set_kv("settings", settings)

    def get_kv(self, key: str, default: Any = None) -> Any:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM kv_store WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return default

    def set_kv(self, key: str, value: Any) -> None:
        encoded = json.dumps(value, ensure_ascii=False)
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO kv_store (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, encoded, now),
            )
            conn.commit()

    def get_settings(self) -> Dict[str, Any]:
        merged = dict(DEFAULT_SETTINGS)
        stored = self.get_kv("settings", {})
        if isinstance(stored, dict):
            merged.update(stored)
        return merged

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        current = self.get_settings()
        current.update(updates)
        self.set_kv("settings", current)
        return current

    def list_sub_sources(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, url, enabled, is_builtin, created_at FROM sub_sources ORDER BY is_builtin DESC, id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def add_sub_source(self, name: str, url: str) -> Dict[str, Any]:
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO sub_sources (name, url, enabled, is_builtin, created_at) VALUES (?, ?, 1, 0, ?)",
                (name, url, now),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id, name, url, enabled, is_builtin, created_at FROM sub_sources WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def toggle_sub_source(self, source_id: int, enabled: bool) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE sub_sources SET enabled = ? WHERE id = ?", (1 if enabled else 0, source_id))
            conn.commit()
            return cur.rowcount > 0

    def delete_sub_source(self, source_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM sub_sources WHERE id = ? AND is_builtin = 0", (source_id,))
            conn.commit()
            return cur.rowcount > 0

    def list_custom_nodes(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, remark, uri, protocol, created_at FROM custom_nodes ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def add_custom_node(self, remark: str, uri: str, protocol: str) -> Dict[str, Any]:
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO custom_nodes (remark, uri, protocol, created_at) VALUES (?, ?, ?, ?)",
                (remark, uri, protocol, now),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id, remark, uri, protocol, created_at FROM custom_nodes WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def delete_custom_node(self, node_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM custom_nodes WHERE id = ?", (node_id,))
            conn.commit()
            return cur.rowcount > 0

    def create_session(self, ttl_seconds: int = 86400) -> str:
        token = secrets.token_urlsafe(32)
        expires = time.time() + ttl_seconds
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
            conn.execute("INSERT INTO sessions (token, expires_at) VALUES (?, ?)", (token, expires))
            conn.commit()
        return token

    def validate_session(self, token: Optional[str]) -> bool:
        if not token:
            return False
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT expires_at FROM sessions WHERE token = ?", (token,)).fetchone()
            if not row:
                return False
            if row["expires_at"] < now:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                return False
            return True
