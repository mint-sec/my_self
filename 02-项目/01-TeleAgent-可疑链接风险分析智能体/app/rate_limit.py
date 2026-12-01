"""限流与体验配额（V5 公网部署）。

三层机制（用户确认的数值）：
1. 体验桶（消耗平台 key 的用户；BYO 用户不扣）
   - 外查桶：瞬时 5 点/10 分钟滑窗 + 时窗 30 点/6 小时滑窗 + 日封顶 60 点（SQLite）
     → 「按时间恢复」：滑窗内最早事件过期即回点（10 分钟窗约每 2 分钟回 1 点）
   - AI 桶：时窗 20 点/1 小时滑窗 + 日封顶 100 点（SQLite）
2. 账号级请求限流（内存）：普通检测 6 次/分钟、深度检测 2 次/分钟
3. 注册/登录防护：每 IP 5 注册/天（SQLite）、登录失败 5 次锁 15 分钟（user_store）

零消耗路径不受限（白名单/本地库/缓存命中/被动信号层——检测本身放行，
配额只在真实外查发生时扣减；外查失败 error 不扣：服务自身的错不向用户收费）。

实现说明：滑窗在内存（重启清零=用户多得少许额度，可接受）；
日封顶在 SQLite（防重启重置刷配额）。
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass

from app.config import Settings
from app.user_store import UserStore


@dataclass
class QuotaVerdict:
    """配额检查结果（含恢复提示，用于 429 响应与前端展示）。"""

    allowed: bool
    reason: str = ""
    kind: str = ""            # external / ai / analyze / deep
    window_desc: str = ""     # 触发的是哪一层
    reset_in_seconds: int = 0  # 预计恢复时间
    remaining: int = 0

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "kind": self.kind,
            "window": self.window_desc,
            "reset_in_seconds": self.reset_in_seconds,
            "remaining": self.remaining,
        }


class _SlidingWindow:
    """内存滑窗计数器：任意 window_seconds 内最多 max_points 点。"""

    def __init__(self, max_points: int, window_seconds: int) -> None:
        self.max_points = max_points
        self.window_seconds = window_seconds
        self._events: deque[float] = deque()

    def _prune(self, now: float) -> None:
        while self._events and self._events[0] <= now - self.window_seconds:
            self._events.popleft()

    def available(self, now: float | None = None) -> int:
        now = now if now is not None else time.time()
        self._prune(now)
        return self.max_points - len(self._events)

    def next_free_in(self, now: float | None = None) -> int:
        """最早事件距窗口过期的时间（恢复等待秒数；0=当前可用）。"""
        now = now if now is not None else time.time()
        self._prune(now)
        if not self._events:
            return 0
        return max(0, int(self._events[0] + self.window_seconds - now) + 1)

    def consume(self, cost: int, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        self._prune(now)
        if len(self._events) + cost > self.max_points:
            return False
        self._events.extend([now] * cost)
        return True


class QuotaService:
    """体验配额服务（三级桶：滑窗内存 ×2 + 日封顶 SQLite）。"""

    def __init__(self, settings: Settings, store: UserStore) -> None:
        self._s = settings
        self._store = store
        # 外查桶两级滑窗（每用户独立）
        self._ext_burst: dict[int, _SlidingWindow] = {}
        self._ext_window: dict[int, _SlidingWindow] = {}
        # AI 桶一级滑窗
        self._ai_window: dict[int, _SlidingWindow] = {}
        # 账号级请求限流（普通/深度两把尺）
        self._rl_analyze: dict[int, _SlidingWindow] = {}
        self._rl_deep: dict[int, _SlidingWindow] = {}

    # ---------------- 体验桶：检查（不扣） ----------------

    def check_external(self, user_id: int, reserve: int = 1) -> QuotaVerdict:
        """外查桶可用性检查（reserve=本次预计至少需要的点数）。"""
        now = time.time()
        burst = self._ext_burst.setdefault(
            user_id, _SlidingWindow(self._s.quota_external_burst, self._s.quota_external_burst_window)
        )
        window = self._ext_window.setdefault(
            user_id, _SlidingWindow(self._s.quota_external_window, self._s.quota_external_window_seconds)
        )
        daily = self._store.get_daily_usage(user_id)["external_points"]
        daily_left = self._s.quota_external_daily - daily

        if daily_left < reserve:
            return QuotaVerdict(
                False, "今日外查额度已用完（次 UTC 日 0 点重置）",
                "external", f"日封顶 {self._s.quota_external_daily} 点", 
                86400, max(0, daily_left),
            )
        if window.available(now) < reserve:
            return QuotaVerdict(
                False, "外查额度恢复中，请稍后再试",
                "external", f"{self._s.quota_external_window} 点/6 小时窗口",
                window.next_free_in(now), window.available(now),
            )
        if burst.available(now) < reserve:
            return QuotaVerdict(
                False, "外查频率过快，请稍后再试",
                "external", f"瞬时 {self._s.quota_external_burst} 点/10 分钟",
                burst.next_free_in(now), burst.available(now),
            )
        return QuotaVerdict(True, remaining=min(
            burst.available(now), window.available(now), daily_left))

    def check_ai(self, user_id: int, reserve: int = 1) -> QuotaVerdict:
        now = time.time()
        window = self._ai_window.setdefault(
            user_id, _SlidingWindow(self._s.quota_ai_window, self._s.quota_ai_window_seconds)
        )
        daily = self._store.get_daily_usage(user_id)["ai_points"]
        daily_left = self._s.quota_ai_daily - daily
        if daily_left < reserve:
            return QuotaVerdict(
                False, "今日 AI 解读额度已用完（次 UTC 日 0 点重置）",
                "ai", f"日封顶 {self._s.quota_ai_daily} 点", 86400, max(0, daily_left),
            )
        if window.available(now) < reserve:
            return QuotaVerdict(
                False, "AI 额度恢复中，本次将使用内置模板解释",
                "ai", f"{self._s.quota_ai_window} 点/1 小时窗口",
                window.next_free_in(now), window.available(now),
            )
        return QuotaVerdict(True, remaining=min(window.available(now), daily_left))

    # ---------------- 体验桶：扣减（检测完成后按实际消耗） ----------------

    def consume_external(self, user_id: int, cost: int) -> None:
        if cost <= 0:
            return
        now = time.time()
        burst = self._ext_burst.setdefault(
            user_id, _SlidingWindow(self._s.quota_external_burst, self._s.quota_external_burst_window)
        )
        window = self._ext_window.setdefault(
            user_id, _SlidingWindow(self._s.quota_external_window, self._s.quota_external_window_seconds)
        )
        # 滑窗尽力扣（超限时按上限扣，保证日封顶准确反映）
        burst.consume(cost)
        window.consume(cost)
        self._store.add_daily_usage(user_id, external=cost)

    def consume_ai(self, user_id: int, cost: int) -> None:
        if cost <= 0:
            return
        window = self._ai_window.setdefault(
            user_id, _SlidingWindow(self._s.quota_ai_window, self._s.quota_ai_window_seconds)
        )
        window.consume(cost)
        self._store.add_daily_usage(user_id, ai=cost)

    # ---------------- 账号级请求限流（内存；普通/深度两把尺） ----------------

    def check_analyze_rate(self, user_id: int, deep: bool) -> QuotaVerdict:
        now = time.time()
        if deep:
            rl = self._rl_deep.setdefault(
                user_id, _SlidingWindow(self._s.rl_deep_per_minute, 60)
            )
            if rl.available(now) < 1:
                return QuotaVerdict(
                    False, "深度检测请求过于频繁（每分钟 2 次）",
                    "deep", f"{self._s.rl_deep_per_minute} 次/分钟",
                    rl.next_free_in(now), 0,
                )
        rl = self._rl_analyze.setdefault(
            user_id, _SlidingWindow(self._s.rl_analyze_per_minute, 60)
        )
        if rl.available(now) < 1:
            return QuotaVerdict(
                False, "检测请求过于频繁，请稍后再试",
                "analyze", f"{self._s.rl_analyze_per_minute} 次/分钟",
                rl.next_free_in(now), 0,
            )
        return QuotaVerdict(True)

    def consume_analyze_rate(self, user_id: int) -> None:
        now = time.time()
        self._rl_analyze.setdefault(
            user_id, _SlidingWindow(self._s.rl_analyze_per_minute, 60)
        ).consume(1, now)

    def consume_deep_rate(self, user_id: int) -> None:
        now = time.time()
        self._rl_deep.setdefault(
            user_id, _SlidingWindow(self._s.rl_deep_per_minute, 60)
        ).consume(1, now)

    # ---------------- 状态总览（/api/auth/me 展示） ----------------

    def quota_overview(self, user_id: int) -> dict:
        ext = self.check_external(user_id, reserve=0)
        ai = self.check_ai(user_id, reserve=0)
        daily = self._store.get_daily_usage(user_id)
        return {
            "external": {
                "remaining": ext.remaining,
                "burst_desc": f"{self._s.quota_external_burst} 点/10 分钟",
                "window_desc": f"{self._s.quota_external_window} 点/6 小时",
                "daily_used": daily["external_points"],
                "daily_limit": self._s.quota_external_daily,
            },
            "ai": {
                "remaining": ai.remaining,
                "window_desc": f"{self._s.quota_ai_window} 点/1 小时",
                "daily_used": daily["ai_points"],
                "daily_limit": self._s.quota_ai_daily,
            },
            "note": "额度随时间自动恢复（滑窗）；白名单/本地库/缓存命中/被动信号不消耗额度",
        }
