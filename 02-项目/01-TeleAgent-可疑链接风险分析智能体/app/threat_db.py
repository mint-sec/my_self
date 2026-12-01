"""本地威胁记录库（SQLite）与 VT 查询缓存。

表结构：
- threats            : 经核验的威胁记录（来源、时间、有效期、状态）
- vt_cache           : VirusTotal 原始报告缓存（省配额）
- urlscan_cache      : urlscan 原始报告缓存（省配额）
- detection_history  : 每次检测的结论流水（V4-5 域名记忆：同域名历史结论反哺决策）

信任策略（方案第 4 节步骤三）：
- 仅当记录“来源可信 且 未过期”时才允许直接给出高风险告警；
- 过期或来源不在信任列表的记录只作为参考信息，不直接判定。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.url_utils import normalize_url

# 允许据此直接判定恶意的来源
TRUSTED_SOURCES = {"openphish", "virustotal", "urlscan"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS threats (
    url_id          TEXT PRIMARY KEY,
    normalized_url  TEXT NOT NULL,
    hostname        TEXT NOT NULL DEFAULT '',
    verdict         TEXT NOT NULL DEFAULT 'malicious',
    source          TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS vt_cache (
    url_id     TEXT PRIMARY KEY,
    payload    TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS urlscan_cache (
    url_id     TEXT PRIMARY KEY,
    payload    TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detection_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname   TEXT NOT NULL,
    url_id     TEXT NOT NULL DEFAULT '',
    verdict    TEXT NOT NULL,
    checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_detection_history_hostname
    ON detection_history(hostname);
CREATE TABLE IF NOT EXISTS report_cache (
    url_id      TEXT NOT NULL,
    deep_scan   INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (url_id, deep_scan)
);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


@dataclass
class ThreatRecord:
    url_id: str
    normalized_url: str
    hostname: str
    verdict: str
    source: str
    first_seen: str
    last_seen: str
    expires_at: str

    @property
    def is_expired(self) -> bool:
        try:
            exp = datetime.fromisoformat(self.expires_at)
        except ValueError:
            return True
        return exp <= _now()

    @property
    def is_trusted(self) -> bool:
        return self.source in TRUSTED_SOURCES

    @property
    def usable_as_malicious(self) -> bool:
        """可信且未过期，才可作为恶意证据直接判定。"""
        return self.is_trusted and not self.is_expired


class ThreatDB:
    """SQLite 封装：线程安全（FastAPI 事件循环 + 少量线程场景）。"""

    def __init__(self, path: str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # ---------------- 威胁记录 ----------------

    def lookup(self, url_id: str) -> ThreatRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM threats WHERE url_id = ?", (url_id,)
            ).fetchone()
        if row is None:
            return None
        return ThreatRecord(
            url_id=row["url_id"],
            normalized_url=row["normalized_url"],
            hostname=row["hostname"],
            verdict=row["verdict"],
            source=row["source"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            expires_at=row["expires_at"],
        )

    def upsert(
        self,
        url_id: str,
        normalized_url: str,
        hostname: str,
        source: str,
        validity_days: float = 14.0,
        verdict: str = "malicious",
    ) -> None:
        now = _now()
        expires = _iso(now + timedelta(days=validity_days))
        with self._lock:
            row = self._conn.execute(
                "SELECT first_seen FROM threats WHERE url_id = ?", (url_id,)
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO threats (url_id, normalized_url, hostname, verdict,"
                    " source, first_seen, last_seen, expires_at, status)"
                    " VALUES (?,?,?,?,?,?,?,?, 'active')",
                    (url_id, normalized_url, hostname, verdict, source,
                     _iso(now), _iso(now), expires),
                )
            else:
                self._conn.execute(
                    "UPDATE threats SET last_seen = ?, expires_at = ?, source = ?,"
                    " status = 'active' WHERE url_id = ?",
                    (_iso(now), expires, source, url_id),
                )
            self._conn.commit()

    def seed_lines(self, lines: list[str], source: str, validity_days: float = 14.0) -> dict:
        """把若干 URL 行写入威胁库（跳过非法行；重复行续期而非重复插入）。

        续期语义：持续出现在 feed 里的活跃钓鱼 URL，刷新 last_seen/expires_at，
        保证每日播种后「仍在传播的威胁」不会因 14 天滚动过期而漏检。
        """
        added, skipped, invalid = 0, 0, 0
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                nu = normalize_url(line)
            except Exception:
                invalid += 1
                continue
            existing = self.lookup(nu.url_id)
            if existing is not None:
                if existing.source == source:
                    # 同源再现：续期（upsert 的 UPDATE 分支刷新 last_seen/expires_at）
                    self.upsert(
                        url_id=nu.url_id,
                        normalized_url=nu.normalized_url,
                        hostname=nu.hostname,
                        source=source,
                        validity_days=validity_days,
                    )
                skipped += 1
                continue
            self.upsert(
                url_id=nu.url_id,
                normalized_url=nu.normalized_url,
                hostname=nu.hostname,
                source=source,
                validity_days=validity_days,
            )
            added += 1
        return {"added": added, "skipped_existing": skipped, "invalid": invalid}

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM threats").fetchone()
        return int(row["c"])

    def example_url(self) -> str | None:
        """取一条最新且未过期的威胁记录，用于演示。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM threats ORDER BY last_seen DESC LIMIT 20"
            ).fetchall()
        for row in rows:
            rec = ThreatRecord(
                url_id=row["url_id"], normalized_url=row["normalized_url"],
                hostname=row["hostname"], verdict=row["verdict"], source=row["source"],
                first_seen=row["first_seen"], last_seen=row["last_seen"],
                expires_at=row["expires_at"],
            )
            if not rec.is_expired:
                return rec.normalized_url
        return None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------------- VT 报告缓存 ----------------

    # no_record 负缓存标记（短 TTL 防重复扣配额：no_report 也缓存，但时效短，
    # 新收录的恶意记录能在短窗口后被重新发现）
    NO_RECORD_FLAG = "_no_record"

    def cache_get(
        self, url_id: str, ttl_hours: float,
        no_record_ttl_hours: float = 0.5,
    ) -> dict | None:
        """读缓存。payload 含 _no_record 标记时用短 TTL（默认 30 分钟）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload, fetched_at FROM vt_cache WHERE url_id = ?", (url_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            fetched = datetime.fromisoformat(row["fetched_at"])
        except ValueError:
            return None
        try:
            payload = json.loads(row["payload"])
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None
        ttl = no_record_ttl_hours if payload.get(self.NO_RECORD_FLAG) else ttl_hours
        if _now() - fetched > timedelta(hours=ttl):
            return None
        return payload

    def cache_put(self, url_id: str, payload: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO vt_cache (url_id, payload, fetched_at) VALUES (?,?,?)"
                " ON CONFLICT(url_id) DO UPDATE SET payload = excluded.payload,"
                " fetched_at = excluded.fetched_at",
                (url_id, json.dumps(payload, ensure_ascii=False), _iso(_now())),
            )
            self._conn.commit()

    # ---------------- urlscan 报告缓存 ----------------

    def urlscan_cache_get(
        self, url_id: str, ttl_hours: float,
        no_record_ttl_hours: float = 0.5,
    ) -> dict | None:
        """读缓存。payload 含 _no_record 标记时用短 TTL（与 VT 同策略）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload, fetched_at FROM urlscan_cache WHERE url_id = ?", (url_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            fetched = datetime.fromisoformat(row["fetched_at"])
        except ValueError:
            return None
        try:
            payload = json.loads(row["payload"])
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None
        ttl = no_record_ttl_hours if payload.get(self.NO_RECORD_FLAG) else ttl_hours
        if _now() - fetched > timedelta(hours=ttl):
            return None
        return payload

    def urlscan_cache_put(self, url_id: str, payload: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO urlscan_cache (url_id, payload, fetched_at) VALUES (?,?,?)"
                " ON CONFLICT(url_id) DO UPDATE SET payload = excluded.payload,"
                " fetched_at = excluded.fetched_at",
                (url_id, json.dumps(payload, ensure_ascii=False), _iso(_now())),
            )
            self._conn.commit()

    # ---------------- 检测报告缓存（V5-P0.2：重复检测零消耗） ----------------

    def report_cache_get(
        self, url_id: str, deep_scan: bool, ttl_minutes: float = 30.0,
    ) -> str | None:
        """读报告缓存（JSON 字符串）。过期返回 None。

        用途：短时间内重复检测同一 URL（同深度开关）时直接复用上次报告——
        外查、智能体决策、AI 解释全部零消耗（平台真实成本为零，故不扣额度）。
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT report_json, created_at FROM report_cache"
                " WHERE url_id = ? AND deep_scan = ?",
                (url_id, 1 if deep_scan else 0),
            ).fetchone()
        if row is None:
            return None
        try:
            created = datetime.fromisoformat(row["created_at"])
        except ValueError:
            return None
        if _now() - created > timedelta(minutes=ttl_minutes):
            return None
        return row["report_json"]

    def report_cache_put(
        self, url_id: str, deep_scan: bool, report_json: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO report_cache (url_id, deep_scan, report_json, created_at)"
                " VALUES (?,?,?,?)"
                " ON CONFLICT(url_id, deep_scan) DO UPDATE SET"
                " report_json = excluded.report_json,"
                " created_at = excluded.created_at",
                (url_id, 1 if deep_scan else 0, report_json, _iso(_now())),
            )
            self._conn.commit()

    def report_cache_invalidate(self, url_id: str) -> None:
        """清除某 URL 的全部报告缓存（用户改 BYO key 后按需调用）。"""
        with self._lock:
            self._conn.execute(
                "DELETE FROM report_cache WHERE url_id = ?", (url_id,)
            )
            self._conn.commit()

    # ---------------- 检测历史（V4-5 域名记忆） ----------------

    def record_detection(self, hostname: str, verdict: str, url_id: str = "",
                         keep_rows: int = 200) -> None:
        """记录一次检测结论（同域名历史可反哺后续决策与前端展示）。

        顺带裁剪该 hostname 的旧记录（保留最近 keep_rows 条），防止表无限膨胀。
        """
        with self._lock:
            self._conn.execute(
                "INSERT INTO detection_history (hostname, url_id, verdict, checked_at)"
                " VALUES (?,?,?,?)",
                (hostname, url_id, verdict, _iso(_now())),
            )
            self._conn.execute(
                "DELETE FROM detection_history WHERE hostname = ? AND id NOT IN ("
                " SELECT id FROM detection_history WHERE hostname = ?"
                " ORDER BY id DESC LIMIT ?)",
                (hostname, hostname, keep_rows),
            )
            self._conn.commit()

    def hostname_stats(self, hostname: str, max_rows: int = 200) -> dict:
        """汇总某主机名的历史检测结论（供 agent 决策与前端历史面板）。

        返回：{"count": 总次数, "last_verdict": 最近结论, "last_checked": 最近时间,
               "verdict_counts": {结论: 次数}}
        无记录时 count=0、last_verdict/last_checked 为空串。
        max_rows 限制聚合范围（防历史无限增长拖慢查询）。
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT verdict, checked_at FROM detection_history WHERE hostname = ?"
                " ORDER BY id DESC LIMIT ?",
                (hostname, max_rows),
            ).fetchall()
        if not rows:
            return {
                "count": 0, "last_verdict": "", "last_checked": "",
                "verdict_counts": {},
            }
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
        return {
            "count": len(rows),
            "last_verdict": rows[0]["verdict"],
            "last_checked": rows[0]["checked_at"],
            "verdict_counts": counts,
        }

    # ---------------- 管理后台：全局检测视图（V6） ----------------

    def recent_detections(self, limit: int = 50) -> list[dict]:
        """最近 N 条全局检测记录（降序；detection_history 为全局域名记忆）。"""
        limit = max(1, min(limit, 200))
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, verdict, checked_at FROM detection_history"
                " ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def verdict_distribution(self, days: float = 1.0) -> dict[str, int]:
        """近 N 天（UTC，支持小数天）检测结论分布。"""
        days = max(0.01, min(days, 90.0))
        with self._lock:
            rows = self._conn.execute(
                "SELECT verdict, COUNT(*) AS n FROM detection_history"
                " WHERE checked_at >= datetime('now', ?)"
                " GROUP BY verdict ORDER BY n DESC",
                (f"-{days} days",),
            ).fetchall()
        return {r["verdict"]: r["n"] for r in rows}

    def detections_count_since(self, days: float = 1.0) -> int:
        """近 N 天（UTC）检测总次数。"""
        days = max(0.01, min(days, 90.0))
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM detection_history"
                " WHERE checked_at >= datetime('now', ?)",
                (f"-{days} days",),
            ).fetchone()
        return int(row["n"])
