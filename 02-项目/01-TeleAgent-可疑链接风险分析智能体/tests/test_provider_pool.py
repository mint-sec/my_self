"""Provider 池路由测试（V6-4）：按源判断是否占用平台配额。

背景（修复前）：只要用户配置了任意一个 key，`resolve()` 就返回 mode="byo"，
而扣费只看这个布尔量——未配置的源其实回退到了平台实例，却完全不扣费。
于是"只填一个 DeepSeek 假 key"就能无限白用平台 VirusTotal/urlscan。
现在每个 source 单独记录来源，扣费按源判断。
"""

from __future__ import annotations

import pytest

from app.config import Settings
from app.provider_pool import ProviderPool
from app.providers.urlscan import UrlscanProvider
from app.providers.virustotal import VirusTotalProvider
from app.threat_db import ThreatDB


class _FakeStore:
    """只实现 get_user_keys 的假用户库。"""

    def __init__(self, keys: dict[str, str] | None = None) -> None:
        self._keys = keys or {}

    def get_user_keys(self, user_id: int) -> dict[str, str]:
        return dict(self._keys)


@pytest.fixture()
def env(tmp_path):
    db = ThreatDB(str(tmp_path / "pool.db"))
    settings = Settings()
    platform_vt = VirusTotalProvider(
        api_key="", base_url="https://example.invalid", timeout=1.0, db=db,
    )
    platform_urlscan = UrlscanProvider(
        api_key="", base_url="https://example.invalid", timeout=1.0, db=db,
    )
    yield settings, db, platform_vt, platform_urlscan
    db.close()


def test_no_keys_uses_platform(env):
    settings, db, vt, us = env
    r = ProviderPool(settings, db, _FakeStore()).resolve(1, vt, us)
    assert r.mode == "platform"
    assert r.vt_from_platform is True
    assert r.urlscan_from_platform is True
    assert r.deepseek_from_platform is True
    assert r.uses_platform_external is True


def test_anonymous_uses_platform(env):
    settings, db, vt, us = env
    r = ProviderPool(settings, db, _FakeStore()).resolve(None, vt, us)
    assert r.mode == "platform"
    assert r.uses_platform_external is True


def test_all_keys_use_none_platform(env):
    settings, db, vt, us = env
    store = _FakeStore({
        "VIRUSTOTAL_API_KEY": "k1",
        "URLSCAN_API_KEY": "k2",
        "DEEPSEEK_API_KEY": "k3",
    })
    r = ProviderPool(settings, db, store).resolve(1, vt, us)
    assert r.mode == "byo"
    assert r.vt_from_platform is False
    assert r.urlscan_from_platform is False
    assert r.deepseek_from_platform is False
    assert r.uses_platform_external is False


def test_only_deepseek_key_still_uses_platform_external(env):
    """V6-4 的核心回归：只配 DeepSeek 不能白用平台 VT/urlscan。"""
    settings, db, vt, us = env
    r = ProviderPool(settings, db, _FakeStore({"DEEPSEEK_API_KEY": "k3"})).resolve(1, vt, us)
    assert r.mode == "byo"
    assert r.vt_from_platform is True
    assert r.urlscan_from_platform is True
    assert r.deepseek_from_platform is False
    assert r.uses_platform_external is True


def test_only_vt_key_keeps_urlscan_on_platform(env):
    settings, db, vt, us = env
    r = ProviderPool(settings, db, _FakeStore({"VIRUSTOTAL_API_KEY": "k1"})).resolve(1, vt, us)
    assert r.vt_from_platform is False
    assert r.urlscan_from_platform is True
    assert r.deepseek_from_platform is True
    assert r.uses_platform_external is True


def test_only_urlscan_key_keeps_vt_on_platform(env):
    settings, db, vt, us = env
    r = ProviderPool(settings, db, _FakeStore({"URLSCAN_API_KEY": "k2"})).resolve(1, vt, us)
    assert r.vt_from_platform is True
    assert r.urlscan_from_platform is False
    assert r.uses_platform_external is True
