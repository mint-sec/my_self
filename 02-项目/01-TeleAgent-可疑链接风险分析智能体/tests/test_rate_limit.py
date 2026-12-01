"""限流与体验桶测试：滑窗、三级配额、账号级请求限流。"""

from __future__ import annotations

import pytest

from app.config import Settings
from app.crypto import fernet_from_master, generate_master_key
from app.rate_limit import QuotaService, _SlidingWindow
from app.user_store import UserStore


@pytest.fixture()
def quota(tmp_path) -> QuotaService:
    settings = Settings()
    # 测试用小限额：外查瞬时 3/60s + 时窗 5/120s + 日 6；AI 时窗 4/60s + 日 8
    settings.quota_external_burst = 3
    settings.quota_external_burst_window = 60
    settings.quota_external_window = 5
    settings.quota_external_window_seconds = 120
    settings.quota_external_daily = 6
    settings.quota_ai_window = 4
    settings.quota_ai_window_seconds = 60
    settings.quota_ai_daily = 8
    settings.rl_analyze_per_minute = 3
    settings.rl_deep_per_minute = 1
    settings.rl_registrations_per_ip_daily = 5
    store = UserStore(str(tmp_path / "q.db"), fernet_from_master(generate_master_key()))
    return QuotaService(settings, store)


class TestSlidingWindow:
    def test_consume_within_limit(self):
        w = _SlidingWindow(3, 60)
        assert w.consume(1) and w.consume(1) and w.consume(1)
        assert w.available() == 0

    def test_exceed_rejected(self):
        w = _SlidingWindow(2, 60)
        assert w.consume(1) and w.consume(1)
        assert not w.consume(1)

    def test_window_expiry_restores(self):
        w = _SlidingWindow(1, 60)
        assert w.consume(1, now=100.0)
        assert not w.consume(1, now=110.0)   # 窗口内
        assert w.consume(1, now=161.0)       # 过期后恢复

    def test_batch_consume(self):
        w = _SlidingWindow(5, 60)
        assert w.consume(3) and w.available() == 2
        assert not w.consume(3)              # 剩 2 不够 3
        assert w.consume(2)


class TestExternalQuota:
    def test_burst_tier_blocks(self, quota):
        uid = quota._store.create_user("u", "x") if False else 1
        # 造一个用户
        uid = quota._store.create_user("burst-user", "hash-placeholder")
        for _ in range(3):  # 瞬时 3 点用完
            assert quota.check_external(uid).allowed
            quota.consume_external(uid, 1)
        v = quota.check_external(uid)
        assert not v.allowed
        assert v.window_desc == "瞬时 3 点/10 分钟"
        assert 0 < v.reset_in_seconds <= 60

    def test_window_tier_blocks_burst_ok(self, quota):
        uid = quota._store.create_user("window-user", "h")
        # 瞬时窗 60s 只放 3 点，绕过方式：等待过期（这里直接操作内部结构模拟）
        burst = quota._ext_burst.setdefault(uid, _SlidingWindow(999, 60))  # 放宽瞬时层
        for _ in range(5):  # 时窗 5 点用完
            quota.consume_external(uid, 1)
        v = quota.check_external(uid)
        assert not v.allowed
        assert "6 小时" in v.window_desc  # 描述文案（数值来自测试 settings）

    def test_daily_tier_blocks(self, quota):
        uid = quota._store.create_user("daily-user", "h")
        quota._store.add_daily_usage(uid, external=6)  # 日封顶直接打满
        v = quota.check_external(uid)
        assert not v.allowed
        assert "今日" in v.reason

    def test_free_paths_not_counted(self, quota):
        # consume 0 点不产生任何消耗
        uid = quota._store.create_user("zero-user", "h")
        quota.consume_external(uid, 0)
        assert quota.check_external(uid).allowed


class TestAiQuota:
    def test_window_and_daily(self, quota):
        uid = quota._store.create_user("ai-user", "h")
        for _ in range(4):
            assert quota.check_ai(uid).allowed
            quota.consume_ai(uid, 1)
        assert not quota.check_ai(uid).allowed

    def test_daily_block(self, quota):
        uid = quota._store.create_user("ai-daily-user", "h")
        quota._store.add_daily_usage(uid, ai=8)
        assert not quota.check_ai(uid).allowed


class TestRequestRateLimit:
    def test_analyze_rate(self, quota):
        uid = quota._store.create_user("rl-user", "h")
        for _ in range(3):
            assert quota.check_analyze_rate(uid, deep=False).allowed
            quota.consume_analyze_rate(uid)
        v = quota.check_analyze_rate(uid, deep=False)
        assert not v.allowed and v.kind == "analyze"

    def test_deep_rate_stricter(self, quota):
        uid = quota._store.create_user("deep-user", "h")
        assert quota.check_analyze_rate(uid, deep=True).allowed
        quota.consume_deep_rate(uid)
        quota.consume_analyze_rate(uid)
        v = quota.check_analyze_rate(uid, deep=True)
        assert not v.allowed and "每分钟" in v.reason


class TestQuotaOverview:
    def test_overview_shape(self, quota):
        uid = quota._store.create_user("ov-user", "h")
        quota.consume_external(uid, 2)
        quota.consume_ai(uid, 1)
        ov = quota.quota_overview(uid)
        assert ov["external"]["daily_used"] == 2
        assert ov["external"]["daily_limit"] == 6
        assert ov["ai"]["daily_used"] == 1
        assert "恢复" in ov["note"]
