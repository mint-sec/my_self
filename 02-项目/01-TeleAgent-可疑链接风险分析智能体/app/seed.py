"""威胁库播种：在线拉取 OpenPhish 公共钓鱼源，失败时回退到离线样本。

用法：
    python -m app.seed            # 在线优先，失败回退离线样本
    python -m app.seed --offline  # 强制只用离线样本（无网络环境演示）
"""

from __future__ import annotations

import sys
from pathlib import Path

import httpx

from app.config import ROOT_DIR, settings
from app.threat_db import ThreatDB

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"  # 302 → GitHub raw（公共钓鱼 URL 列表）
OFFLINE_SAMPLE_PATH = ROOT_DIR / "data" / "seed_sample.txt"
FEED_VALIDITY_DAYS = 14.0


def _load_offline_lines() -> list[str]:
    if not OFFLINE_SAMPLE_PATH.exists():
        return []
    # utf-8-sig 兼容 Windows 下带 BOM 的文件
    return OFFLINE_SAMPLE_PATH.read_text(encoding="utf-8-sig").splitlines()


def _fetch_online_lines(timeout: float = 40.0) -> list[str]:
    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        resp = client.get(OPENPHISH_FEED_URL)
        resp.raise_for_status()
        return resp.text.splitlines()


def seed_threat_db(db: ThreatDB, try_online: bool = True) -> dict:
    """播种威胁库。返回统计信息。"""
    source = "openphish"
    lines: list[str] = []
    mode = "offline"
    if try_online:
        try:
            lines = [ln for ln in _fetch_online_lines() if ln.strip()]
            mode = "online"
        except Exception as exc:
            print(f"[seed] 在线拉取 OpenPhish 失败（{type(exc).__name__}），改用离线样本")
    if not lines:
        lines = _load_offline_lines()
        mode = "offline-sample" if lines else "empty"

    stats = db.seed_lines(lines, source=source, validity_days=FEED_VALIDITY_DAYS)
    stats["mode"] = mode
    stats["total_records"] = db.count()
    return stats


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    try_online = "--offline" not in argv
    db = ThreatDB(settings.threat_db_path)
    stats = seed_threat_db(db, try_online=try_online)
    print(f"[seed] 播种完成：{stats}")
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
