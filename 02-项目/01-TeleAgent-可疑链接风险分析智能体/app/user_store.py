"""用户数据存储：账号、加密 BYO Key、日用量（SQLite）。

表结构（与威胁库共库或独立库，由 AUTH_DB_PATH 决定）：
- users          账号（密码 PBKDF2 哈希、登录失败锁定、禁用标志）
- user_keys      用户 BYO Key（Fernet 密文；MASTER_KEY 只在环境变量）
- usage_daily    体验桶日封顶计数（UTC 日；滑窗部分在内存，见 rate_limit.py）
- reg_daily      注册防灌水（每 IP 每日计数）

红线：
- 密钥明文只在解密后短暂存在于请求处理路径，日志永不记录；
- 读取接口只返回"是否已配置/掩码"，绝不回显完整密钥。
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.crypto import CryptoError, decrypt_value, encrypt_value, mask_secret
from cryptography.fernet import Fernet

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    is_admin        INTEGER NOT NULL DEFAULT 0,
    is_disabled     INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS user_keys (
    user_id         INTEGER NOT NULL,
    key_name        TEXT NOT NULL,
    encrypted_value TEXT NOT NULL,
    updated_at      TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (user_id, key_name)
);
CREATE TABLE IF NOT EXISTS usage_daily (
    user_id     INTEGER NOT NULL,
    day         TEXT NOT NULL,
    external_points INTEGER NOT NULL DEFAULT 0,
    ai_points       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS reg_daily (
    ip      TEXT NOT NULL,
    day     TEXT NOT NULL,
    count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, day)
);
"""

# 允许用户配置的密钥项（与 config_store 对齐）
USER_KEY_NAMES = ("VIRUSTOTAL_API_KEY", "DEEPSEEK_API_KEY", "URLSCAN_API_KEY")

MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_MINUTES = 15


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class User:
    id: int
    username: str
    is_admin: bool
    is_disabled: bool
    created_at: str

    def as_public(self) -> dict:
        """对外安全的字段（不含哈希、锁定等内部状态）。"""
        return {
            "id": self.id,
            "username": self.username,
            "is_admin": self.is_admin,
            "created_at": self.created_at,
        }


class UserStore:
    """用户存储（线程安全，SQLite）。"""

    def __init__(self, path: str, fernet: Fernet) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._fernet = fernet
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # ---------------- 账号 ----------------

    def create_user(self, username: str, password_hash: str,
                    is_admin: bool = False) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO users (username, password_hash, is_admin)"
                " VALUES (?, ?, ?)",
                (username, password_hash, 1 if is_admin else 0),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def username_exists(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
        return row is not None

    def get_user(self, user_id: int) -> User | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        return self._row_to_user(row) if row else None

    def get_user_by_username(self, username: str) -> User | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return self._row_to_user(row) if row else None

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            id=row["id"],
            username=row["username"],
            is_admin=bool(row["is_admin"]),
            is_disabled=bool(row["is_disabled"]),
            created_at=row["created_at"],
        )

    def get_password_hash(self, user_id: int) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT password_hash, is_disabled FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        return row["password_hash"] if row else None

    # ---------------- 登录失败锁定（SQLite 持久化，防重启绕过） ----------------

    def login_locked(self, user_id: int) -> bool:
        """账号当前是否处于锁定窗口。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT locked_until, failed_attempts FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if not row or not row["locked_until"]:
            return False
        try:
            until = datetime.fromisoformat(row["locked_until"])
            return until > datetime.now(timezone.utc)
        except ValueError:
            return False

    def record_login_failure(self, user_id: int) -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT failed_attempts FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            attempts = (row["failed_attempts"] if row else 0) + 1
            if attempts >= MAX_LOGIN_ATTEMPTS:
                from datetime import timedelta

                lock_until = (
                    datetime.now(timezone.utc) + timedelta(minutes=LOGIN_LOCK_MINUTES)
                ).isoformat()
                self._conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ?"
                    " WHERE id = ?",
                    (attempts, lock_until, user_id),
                )
            else:
                self._conn.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (attempts, user_id),
                )
            self._conn.commit()

    def record_login_success(self, user_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL"
                " WHERE id = ?",
                (user_id,),
            )
            self._conn.commit()

    # ---------------- 用户 BYO Key（Fernet 加密） ----------------

    def set_user_key(self, user_id: int, key_name: str, plaintext: str) -> None:
        if key_name not in USER_KEY_NAMES:
            raise ValueError(f"不允许的密钥项：{key_name}")
        token = encrypt_value(self._fernet, plaintext.strip())
        with self._lock:
            self._conn.execute(
                "INSERT INTO user_keys (user_id, key_name, encrypted_value, updated_at)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT(user_id, key_name) DO UPDATE SET"
                " encrypted_value = excluded.encrypted_value,"
                " updated_at = excluded.updated_at",
                (user_id, key_name, token, _utc_now_iso()),
            )
            self._conn.commit()

    def clear_user_key(self, user_id: int, key_name: str) -> bool:
        if key_name not in USER_KEY_NAMES:
            raise ValueError(f"不允许的密钥项：{key_name}")
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM user_keys WHERE user_id = ? AND key_name = ?",
                (user_id, key_name),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_user_keys(self, user_id: int) -> dict[str, str]:
        """解密返回用户密钥明文（仅请求处理路径使用，禁止日志/回显）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key_name, encrypted_value FROM user_keys WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        out: dict[str, str] = {}
        for row in rows:
            try:
                out[row["key_name"]] = decrypt_value(
                    self._fernet, row["encrypted_value"]
                )
            except CryptoError:
                # MASTER_KEY 变更后旧密文不可读：跳过（视为未配置），管理端可清理
                continue
        return out

    def user_key_status(self, user_id: int) -> list[dict]:
        """只读回显：是否已配置 + 掩码（绝不含完整密钥）。"""
        plaintexts = self.get_user_keys(user_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT key_name, updated_at FROM user_keys WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        updated = {r["key_name"]: r["updated_at"] for r in rows}
        return [
            {
                "name": name,
                "configured": name in plaintexts,
                "masked_preview": mask_secret(plaintexts[name]) if name in plaintexts else None,
                "updated_at": updated.get(name),
            }
            for name in USER_KEY_NAMES
        ]

    # ---------------- 日用量（体验桶第 3 级封顶，SQLite 持久化） ----------------

    def get_daily_usage(self, user_id: int, day: str | None = None) -> dict[str, int]:
        day = day or _utc_day()
        with self._lock:
            row = self._conn.execute(
                "SELECT external_points, ai_points FROM usage_daily"
                " WHERE user_id = ? AND day = ?",
                (user_id, day),
            ).fetchone()
        return {
            "external_points": row["external_points"] if row else 0,
            "ai_points": row["ai_points"] if row else 0,
        }

    def add_daily_usage(self, user_id: int, external: int = 0, ai: int = 0) -> None:
        day = _utc_day()
        with self._lock:
            self._conn.execute(
                "INSERT INTO usage_daily (user_id, day, external_points, ai_points)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT(user_id, day) DO UPDATE SET"
                " external_points = external_points + excluded.external_points,"
                " ai_points = ai_points + excluded.ai_points",
                (user_id, day, external, ai),
            )
            self._conn.commit()

    # ---------------- 注册防灌水（每 IP 每日） ----------------

    def registration_count_today(self, ip: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT count FROM reg_daily WHERE ip = ? AND day = ?",
                (ip, _utc_day()),
            ).fetchone()
        return row["count"] if row else 0

    def record_registration(self, ip: str) -> None:
        day = _utc_day()
        with self._lock:
            self._conn.execute(
                "INSERT INTO reg_daily (ip, day, count) VALUES (?, ?, 1)"
                " ON CONFLICT(ip, day) DO UPDATE SET count = count + 1",
                (ip, day),
            )
            self._conn.commit()

    # ---------------- 管理后台查询（V6；只读聚合，绝不回显完整密钥） ----------------

    def list_users_admin(self, day: str | None = None) -> list[dict]:
        """管理端用户列表：账号状态 + BYO 配置数 + 今日/累计用量。

        累计含今日（usage_daily 覆盖全历史）；不返回 password_hash 等敏感字段。
        """
        day = day or _utc_day()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT u.id, u.username, u.is_admin, u.is_disabled,
                       u.failed_attempts, u.locked_until, u.created_at,
                       COALESCE(td.external_points, 0) AS today_external,
                       COALESCE(td.ai_points, 0)       AS today_ai,
                       COALESCE(SUM(ud.external_points), 0) AS total_external,
                       COALESCE(SUM(ud.ai_points), 0)       AS total_ai,
                       (SELECT COUNT(*) FROM user_keys k
                         WHERE k.user_id = u.id) AS key_count
                FROM users u
                LEFT JOIN usage_daily td
                       ON td.user_id = u.id AND td.day = ?
                LEFT JOIN usage_daily ud
                       ON ud.user_id = u.id
                GROUP BY u.id
                ORDER BY u.id
                """,
                (day,),
            ).fetchall()
        return [dict(r) for r in rows]

    def usage_by_day(self, days: int = 14) -> list[dict]:
        """近 N 天全站按日聚合用量（UTC 日，升序；活跃用户=当日有消耗记录）。"""
        days = max(1, min(days, 90))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day,
                       SUM(external_points) AS external_points,
                       SUM(ai_points)       AS ai_points,
                       COUNT(DISTINCT user_id) AS active_users
                FROM usage_daily
                WHERE day >= date('now', ?)
                GROUP BY day
                ORDER BY day
                """,
                (f"-{days} days",),
            ).fetchall()
        return [dict(r) for r in rows]

    def registration_stats(self, days: int = 7) -> list[dict]:
        """近 N 天注册来源（每 IP 每日计数，防灌水可见性；降序）。"""
        days = max(1, min(days, 90))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ip, day, count FROM reg_daily
                WHERE day >= date('now', ?)
                ORDER BY day DESC, count DESC
                """,
                (f"-{days} days",),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_users(self) -> dict[str, int]:
        """用户统计：总数 / 管理员 / 禁用 / 今日新增。"""
        day = _utc_day()
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
            admins = self._conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE is_admin = 1"
            ).fetchone()["n"]
            disabled = self._conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE is_disabled = 1"
            ).fetchone()["n"]
            today_new = self._conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE created_at >= ?",
                (day,),
            ).fetchone()["n"]
        return {
            "total": total,
            "admins": admins,
            "disabled": disabled,
            "today_new": today_new,
        }

    def set_user_disabled(self, user_id: int, disabled: bool) -> bool:
        """禁用/启用账号（登录与既有会话均即时生效，见 auth.resolve_user）。"""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE users SET is_disabled = ? WHERE id = ?",
                (1 if disabled else 0, user_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def unlock_user(self, user_id: int) -> bool:
        """清除登录失败计数与锁定窗口。"""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user_id,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
