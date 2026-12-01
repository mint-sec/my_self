"""VirusTotal Provider 测试（全部使用 httpx.MockTransport，不发起真实请求）。"""

from __future__ import annotations

import httpx
import pytest

from app.providers.virustotal import (
    VirusTotalProvider,
    _is_reputable_engine,
    summarize_vt_report,
)
from app.url_utils import normalize_url
from testdata import vt_payload


def _make_provider(handler, db, min_interval_seconds: float = 0.0) -> VirusTotalProvider:
    return VirusTotalProvider(
        api_key="test-key",
        base_url="https://www.virustotal.com",
        timeout=5.0,
        db=db,
        min_interval_seconds=min_interval_seconds,
        cache_ttl_hours=24.0,
        transport=httpx.MockTransport(handler),
    )


class TestStatusMapping:
    @pytest.mark.asyncio
    async def test_ok_with_reputable_hit(self, db):
        payload = vt_payload(malicious=5, reputable_engines=["Kaspersky", "ESET-NOD32"])
        provider = _make_provider(lambda req: httpx.Response(200, json=payload), db)
        nu = normalize_url("https://bad.example.com/login")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        summary = summarize_vt_report(result.data, nu.url_id)
        assert summary.reputable_hits == 2
        assert "Kaspersky" in summary.reputable_malicious

    @pytest.mark.asyncio
    async def test_404_is_no_report_not_error(self, db):
        provider = _make_provider(
            lambda req: httpx.Response(404, json={"error": {"code": "NotFoundError"}}), db
        )
        result = await provider.lookup_url(normalize_url("https://unknown.example.com/x"))
        assert result.status == "no_report"
        assert result.error is None  # 无报告 ≠ 错误

    @pytest.mark.asyncio
    async def test_404_negative_cache_blocks_repeat_calls(self, db):
        """负缓存（V5-P0.1 修复）：no_report 也缓存（短 TTL）——
        短时间内重复检测同一"无记录"URL 不再真实消耗 VT 配额。"""
        calls = 0

        def handler(req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

        provider = _make_provider(handler, db)
        nu = normalize_url("https://repeat-unknown.example.com/x")
        r1 = await provider.lookup_url(nu)
        assert r1.status == "no_report" and r1.cached is False
        r2 = await provider.lookup_url(nu)
        assert r2.status == "no_report" and r2.cached is True  # 第二次命中负缓存
        assert calls == 1  # 只真实调用了一次
        # 当日计数也只记 1（缓存命中不计）
        assert provider.calls_today == 1

    @pytest.mark.asyncio
    async def test_negative_cache_expires_by_ttl(self, db):
        """负缓存短 TTL 过期后重新真实查询（新收录的恶意记录能被发现）。"""
        calls = 0

        def handler(req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(404, json={})

        provider = VirusTotalProvider(
            api_key="test-key", base_url="https://www.virustotal.com",
            timeout=5.0, db=db, min_interval_seconds=0.0,
            cache_ttl_hours=24.0, no_record_ttl_hours=0.0,  # 立即过期
            transport=httpx.MockTransport(handler),
        )
        nu = normalize_url("https://expire-test.example.com/x")
        await provider.lookup_url(nu)
        r2 = await provider.lookup_url(nu)
        assert r2.cached is False  # TTL 归零 → 负缓存失效，重新查询
        assert calls == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status,code", [
        (401, "auth_failed"),
        (403, "forbidden"),
        (429, "rate_limited"),
        (500, "service_error"),
        (503, "service_error"),
    ])
    async def test_error_statuses(self, db, status, code):
        provider = _make_provider(lambda req: httpx.Response(status, json={}), db)
        result = await provider.lookup_url(normalize_url("https://x.example.com/"))
        assert result.status == "error"
        assert result.error.code == code

    @pytest.mark.asyncio
    async def test_timeout(self, db):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("read timeout", request=request)

        provider = _make_provider(handler, db)
        result = await provider.lookup_url(normalize_url("https://slow.example.com/"))
        assert result.status == "error"
        assert result.error.code == "timeout"

    @pytest.mark.asyncio
    async def test_malformed_json(self, db):
        provider = _make_provider(lambda req: httpx.Response(200, text="not json at all"), db)
        result = await provider.lookup_url(normalize_url("https://broken.example.com/"))
        assert result.status == "error"
        assert result.error.code == "parse_failed"

    @pytest.mark.asyncio
    async def test_bad_structure(self, db):
        provider = _make_provider(lambda req: httpx.Response(200, json={"unexpected": 1}), db)
        result = await provider.lookup_url(normalize_url("https://weird.example.com/"))
        assert result.status == "error"
        assert result.error.code == "parse_failed"

    @pytest.mark.asyncio
    async def test_not_configured(self, db):
        provider = _make_provider(lambda req: httpx.Response(200, json={}), db)
        provider._api_key = ""
        result = await provider.lookup_url(normalize_url("https://x.example.com/"))
        assert result.status == "not_configured"
        assert result.error.code == "not_configured"


class TestCacheAndRateLimit:
    @pytest.mark.asyncio
    async def test_cache_hit_avoids_second_call(self, db):
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json=vt_payload(malicious=0))

        nu = normalize_url("https://cached.example.com/")
        p1 = _make_provider(handler, db)
        r1 = await p1.lookup_url(nu)
        assert r1.status == "ok" and not r1.cached
        p2 = _make_provider(handler, db)  # 新实例，同一 db
        r2 = await p2.lookup_url(nu)
        assert r2.status == "ok" and r2.cached
        assert calls["n"] == 1  # 只真正调用过一次

    @pytest.mark.asyncio
    async def test_rate_limit_wait_too_long_errors(self, db):
        provider = _make_provider(
            lambda req: httpx.Response(200, json=vt_payload()),
            db,
            min_interval_seconds=999.0,  # 远超 MAX_RATE_WAIT_SECONDS
        )
        nu = normalize_url("https://rl.example.com/")
        nu2 = normalize_url("https://rl2.example.com/")  # 不同 URL，避开缓存
        r1 = await provider.lookup_url(nu)
        assert r1.status == "ok"
        r2 = await provider.lookup_url(nu2)
        assert r2.status == "error"
        assert r2.error.code == "rate_limited"


class TestSummary:
    def test_reputable_engine_matching(self):
        assert _is_reputable_engine("Kaspersky")
        assert _is_reputable_engine("Google Safebrowsing")
        assert _is_reputable_engine("ESET-NOD32")
        assert _is_reputable_engine("Microsoft Defender")
        assert not _is_reputable_engine("QwertysFakeScanner")

    def test_missing_engines_flagged(self):
        payload = vt_payload(malicious=2, has_engines=False)
        summary = summarize_vt_report(payload, "x")
        assert summary.has_engine_results is False
        assert summary.total_malicious == 2
        assert summary.reputable_hits == 0

    def test_permalink(self):
        payload = vt_payload()
        summary = summarize_vt_report(payload, "aHR0cA")
        assert summary.permalink() == "https://www.virustotal.com/gui/url/aHR0cA"
