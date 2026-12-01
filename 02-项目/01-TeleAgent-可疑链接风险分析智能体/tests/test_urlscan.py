"""urlscan Provider 测试（MockTransport，不发起真实请求）。"""

from __future__ import annotations

import json

import httpx
import pytest

from app.providers.urlscan import UrlscanProvider, summarize_urlscan_result
from app.url_utils import normalize_url


def _search_payload(total: int = 5, uuid: str = "scan-uuid-123") -> dict:
    return {
        "total": total,
        "results": [
            {
                "_id": uuid,
                "page": {"url": "https://example.com/", "domain": "example.com"},
                "task": {"url": "https://example.com/", "time": "2026-10-20T10:00:00.000Z"},
                "screenshot": "https://urlscan.io/screenshots/scan-uuid-123.png",
            }
        ],
    }


def _result_payload(
    uuid: str = "scan-uuid-123",
    malicious: bool | None = None,
    final_url: str = "https://example.com/",
    screenshot: str | None = "https://urlscan.io/screenshots/scan-uuid-123.png",
) -> dict:
    verdicts: dict = {}
    if malicious is not None:
        verdicts = {"overall": {
            "malicious": malicious,
            "suspicious": False if malicious is False else True,
            "score": 100 if malicious else 0,
        }}
    return {
        "_id": uuid,
        "task": {"url": "https://example.com/", "time": "2026-10-20T10:00:00.000Z",
                 "visibility": "public"},
        "page": {"url": final_url, "domain": "example.com", "server": "nginx",
                 "country": "US"},
        "verdicts": verdicts,
        "screenshot": screenshot,
    }


def _make(handler, db, api_key: str = "us-test-key") -> UrlscanProvider:
    return UrlscanProvider(
        api_key=api_key,
        base_url="https://urlscan.io",
        timeout=5.0,
        db=db,
        cache_ttl_hours=24.0,
        transport=httpx.MockTransport(handler),
    )


class TestSummarize:
    def test_full_structure(self):
        s = summarize_urlscan_result(_result_payload(malicious=True), search_total=5)
        assert s.malicious is True
        assert s.uuid == "scan-uuid-123"
        assert s.screenshot_url and s.screenshot_url.startswith("https://")
        assert s.has_verdicts is True
        assert s.is_stale is False  # 2026-10-20 近期

    def test_no_verdicts_tolerated(self):
        s = summarize_urlscan_result(_result_payload(malicious=None))
        assert s.malicious is None
        assert s.has_verdicts is False

    def test_missing_id_raises(self):
        with pytest.raises(ValueError):
            summarize_urlscan_result({"page": {}})

    def test_real_shape_without_id_uses_injected_uuid(self):
        """实测回归：result 端点响应不含 _id，uuid 由 Provider 注入 _uuid。"""
        payload = {  # 模拟 roblox.com.et 的真实响应形状（无 _id、screenshot=null）
            "task": {"url": "https://x.example.com/", "time": "2026-10-20T10:00:00.000Z"},
            "page": {"url": "https://x.example.com/", "domain": "x.example.com"},
            "verdicts": {"overall": {
                "malicious": True, "score": 100,
                "categories": ["phishing"], "brands": ["roblox"],
            }},
            "screenshot": None,  # 实测可能为 null
        }
        # 无 _id 且无 _uuid 应报错
        with pytest.raises(ValueError):
            summarize_urlscan_result(dict(payload), search_total=3)
        # 注入 _uuid 后正常解析
        payload["_uuid"] = "01a16717-0785-740f-a67c-50ea34d028fe"
        s = summarize_urlscan_result(payload, search_total=3)
        assert s.uuid == "01a16717-0785-740f-a67c-50ea34d028fe"
        assert s.malicious is True
        assert s.categories == ["phishing"]
        assert s.brands == ["roblox"]
        # screenshot 为 null → 按规律构造
        assert s.screenshot_url == "https://urlscan.io/screenshots/01a16717-0785-740f-a67c-50ea34d028fe.png"
        assert s.result_url == "https://urlscan.io/result/01a16717-0785-740f-a67c-50ea34d028fe/"


class TestProviderFlow:
    @pytest.mark.asyncio
    async def test_two_step_call_chain(self, db):
        """search → result 两步调用链（实测行为）。"""
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            if "/api/v1/search/" in str(request.url):
                return httpx.Response(200, json=_search_payload(total=5))
            if "/api/v1/result/scan-uuid-123/" in str(request.url):
                return httpx.Response(200, json=_result_payload(malicious=True))
            return httpx.Response(404)

        provider = _make(handler, db)
        nu = normalize_url("https://example.com/")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        assert result.data["_id"] == "scan-uuid-123"
        assert result.data["_search_total"] == 5
        assert result.data["_uuid"] == "scan-uuid-123"  # 实测回归：注入 uuid
        # 恰好两次请求：search + result
        assert len(calls) == 2
        assert "/api/v1/search/" in calls[0]
        assert "/api/v1/result/scan-uuid-123/" in calls[1]
        # 密钥头验证
        summary = summarize_urlscan_result(result.data, 5)
        assert summary.malicious is True

    @pytest.mark.asyncio
    async def test_search_empty_is_no_report(self, db):
        def handler(request: httpx.Request) -> httpx.Response:
            if "/api/v1/search/" in str(request.url):
                return httpx.Response(200, json={"total": 0, "results": []})
            return httpx.Response(404)

        provider = _make(handler, db)
        result = await provider.lookup_url(normalize_url("https://never-scanned.example.com/"))
        assert result.status == "no_report"
        assert result.notes  # 带说明（≠安全）

    @pytest.mark.asyncio
    async def test_search_empty_negative_cache_blocks_repeat(self, db):
        """负缓存（V5-P0.1 修复）：search 无记录也缓存（短 TTL）——
        短时间内重复检测不再真实消耗 urlscan 请求。"""
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json={"total": 0, "results": []})

        nu = normalize_url("https://repeat-never-scanned.example.com/")
        p1 = _make(handler, db)
        r1 = await p1.lookup_url(nu)
        assert r1.status == "no_report" and r1.cached is False
        p2 = _make(handler, db)  # 新实例、同一 db
        r2 = await p2.lookup_url(nu)
        assert r2.status == "no_report" and r2.cached is True
        assert calls["n"] == 1  # 第二次命中负缓存，零真实请求

    @pytest.mark.asyncio
    async def test_cache_hit_avoids_second_query(self, db):
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if "/api/v1/search/" in str(request.url):
                return httpx.Response(200, json=_search_payload())
            return httpx.Response(200, json=_result_payload(malicious=False))

        nu = normalize_url("https://cached-usc.example.com/")
        p1 = _make(handler, db)
        r1 = await p1.lookup_url(nu)
        assert r1.status == "ok" and not r1.cached
        p2 = _make(handler, db)  # 新实例、同一 db
        r2 = await p2.lookup_url(nu)
        assert r2.status == "ok" and r2.cached
        assert calls["n"] == 2  # 只有第一次的两步

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status,code", [
        (401, "auth_failed"), (403, "auth_failed"), (429, "rate_limited"),
        (500, "service_error"), (503, "service_error"),
    ])
    async def test_search_error_statuses(self, db, status, code):
        provider = _make(lambda req: httpx.Response(status, json={}), db)
        result = await provider.lookup_url(normalize_url("https://x.example.com/"))
        assert result.status == "error"
        assert result.error.code == code

    @pytest.mark.asyncio
    async def test_result_404_is_no_report(self, db):
        def handler(request: httpx.Request) -> httpx.Response:
            if "/api/v1/search/" in str(request.url):
                return httpx.Response(200, json=_search_payload())
            return httpx.Response(404)  # result 端点 404

        provider = _make(handler, db)
        result = await provider.lookup_url(normalize_url("https://gone.example.com/"))
        assert result.status == "no_report"

    @pytest.mark.asyncio
    async def test_timeout_on_search(self, db):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        provider = _make(handler, db)
        result = await provider.lookup_url(normalize_url("https://slow.example.com/"))
        assert result.status == "error"
        assert result.error.code == "timeout"

    @pytest.mark.asyncio
    async def test_not_configured(self, db):
        provider = _make(lambda req: httpx.Response(200, json={}), db, api_key="")
        result = await provider.lookup_url(normalize_url("https://x.example.com/"))
        assert result.status == "not_configured"
        assert result.error.code == "not_configured"

    @pytest.mark.asyncio
    async def test_api_key_header_sent(self, db):
        seen: dict = {}

        def handler(request: httpx.Request) -> httpx.Response:
            if "/api/v1/search/" in str(request.url):
                seen["key"] = request.headers.get("API-Key")
                return httpx.Response(200, json=_search_payload())
            return httpx.Response(200, json=_result_payload(malicious=False))

        provider = _make(handler, db, api_key="my-secret-usc-key")
        await provider.lookup_url(normalize_url("https://example.com/"))
        assert seen["key"] == "my-secret-usc-key"


class TestWorkflowIntegration:
    """workflow 中 urlscan 证据转换的集成行为。"""

    async def test_urlscan_malicious_page_evidence(self, db, settings):
        from app.providers.base import ProviderError, ProviderResult
        from testdata import FakeProvider
        from app.workflow import analyze

        payload = _result_payload(malicious=True)
        payload["_search_total"] = 3
        us = FakeProvider(ProviderResult(status="ok", data=payload))
        vt = FakeProvider(ProviderResult(status="no_report"))

        # 直接模拟决策为 urlscan-only
        import app.workflow as wf
        original = wf.agent_escalation_decider

        class _D:
            decision = "urlscan"
            reason = "需要页面证据"
            confidence = 0.8
            provider = "deepseek_agent"
            error = None
            use_vt = False
            use_urlscan = True

        async def _fake(facts, budget, settings=None, client=None, available_tools=()):
            return _D()

        wf.agent_escalation_decider = _fake
        try:
            report = await analyze(
                "https://example.com/", "url", db=db, vt_provider=vt,
                settings=settings, urlscan_provider=us,
            )
        finally:
            wf.agent_escalation_decider = original

        ids = [e.id for e in report.evidence]
        assert "urlscan:page-malicious" in ids
        assert any(e.category == "malicious_evidence" for e in report.evidence)
        assert report.verdict_status == "malicious_evidence"
        assert "urlscan:screenshot" in ids
        # VT 未被调用（工具选择 urlscan-only）
        assert vt.calls == 0
        assert us.calls == 1
        # 写回本地库
        from app.url_utils import normalize_url as nurl
        nu = nurl("https://example.com/")
        assert db.lookup(nu.url_id) is not None

    async def test_urlscan_no_report_adds_unknowns(self, db, settings):
        from app.providers.base import ProviderResult
        from testdata import FakeProvider, provider_for_mode
        from app.workflow import analyze

        us = FakeProvider(ProviderResult(
            status="no_report",
            notes=["搜索覆盖期内（约 90 天）无该 URL 的扫描记录（命中 0/0）"],
        ))
        vt = provider_for_mode("clean")

        import app.workflow as wf
        original = wf.agent_escalation_decider

        class _D:
            decision = "both"
            reason = "双源复核"
            confidence = 0.8
            provider = "deepseek_agent"
            error = None
            use_vt = True
            use_urlscan = True

        async def _fake(facts, budget, settings=None, client=None, available_tools=()):
            return _D()

        wf.agent_escalation_decider = _fake
        try:
            report = await analyze(
                "https://unknown-clean.org/", "url", db=db, vt_provider=vt,
                settings=settings, urlscan_provider=us,
            )
        finally:
            wf.agent_escalation_decider = original

        assert any("页面级证据缺失" in u for u in report.unknowns)
        us_source = [s for s in report.sources if s.name == "urlscan"][0]
        assert us_source.status == "no_report"
