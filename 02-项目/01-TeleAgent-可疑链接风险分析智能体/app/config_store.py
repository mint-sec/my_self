"""用户自填密钥（BYO Key）存储：SQLite 配置表。

设计要点（对应隐私要求）：
- 密钥只存后端 SQLite（app_config 表），不落 .env、不进前端；
- 读取 API 永远只返回“是否已配置/掩码预览”，绝不回显完整密钥；
- 配置热生效：写入后立即重建 Provider 与 Settings 快照，无需重启服务；
- 变更记录审计日志（配置时间与配置项，不含密钥值）。

表结构与 threats.db 共库（data/threats.db 的 app_config 表），
也可通过 env var BYO_DB_PATH 独立。
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path


_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS app_config_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT NOT NULL,
    action      TEXT NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

# 允许通过 UI 配置的键（白名单，防止任意 env 注入）
CONFIGURABLE_KEYS = {"VIRUSTOTAL_API_KEY", "DEEPSEEK_API_KEY", "URLSCAN_API_KEY"}


@dataclass
class KeyStatus:
    """密钥状态（用于只读回显，不含密钥本体）。"""

    name: str
    configured: bool
    masked_preview: str | None  # 如 "ab1****xy9"，仅提示配置的是哪把钥匙
    updated_at: str | None
    source: str  # "byo"（用户自填） / "env"（.env 启动加载）


class ConfigStore:
    """SQLite 配置存储（线程安全）。"""

    def __init__(self, path: str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def get(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM app_config WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else None

    def set(self, key: str, value: str) -> None:
        if key not in CONFIGURABLE_KEYS:
            raise ValueError(f"不允许配置的键：{key}")
        with self._lock:
            self._conn.execute(
                "INSERT INTO app_config (key, value, updated_at)"
                " VALUES (?, ?, datetime('now'))"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
                " updated_at = excluded.updated_at",
                (key, value),
            )
            self._conn.execute(
                "INSERT INTO app_config_audit (key, action) VALUES (?, 'set')", (key,)
            )
            self._conn.commit()

    def clear(self, key: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM app_config WHERE key = ?", (key,))
            deleted = cur.rowcount > 0
            if deleted:
                self._conn.execute(
                    "INSERT INTO app_config_audit (key, action) VALUES (?, 'clear')", (key,)
                )
                self._conn.commit()
        return deleted

    def status(self, key: str, env_value: str) -> KeyStatus:
        value = self.get(key)
        if value:
            masked = value[:3] + "****" + value[-3:] if len(value) > 10 else "****"
            with self._lock:
                row = self._conn.execute(
                    "SELECT updated_at FROM app_config WHERE key = ?", (key,)
                ).fetchone()
            return KeyStatus(
                name=key, configured=True, masked_preview=masked,
                updated_at=row["updated_at"] if row else None, source="byo",
            )
        return KeyStatus(
            name=key, configured=bool(env_value),
            masked_preview=None, updated_at=None, source="env" if env_value else "",
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
