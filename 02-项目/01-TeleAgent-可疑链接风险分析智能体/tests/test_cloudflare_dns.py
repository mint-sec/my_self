"""DNS 被动信号 Provider 测试（MockTransport，不发起真实请求）。

V4-9 双源语义：阿里 DoH 主源（存在性/NXDOMAIN）+ Cloudflare 双查询副源（拦截）。
"""

from __future__ import annotations

import httpx
import pytest

from app.providers.cloudflare_dns import CloudflareDNSProvider
from app.url_utils import normalize_url


def _dns_json(status: int, with_answer: bool = True) -> dict:
    payload: dict = {"Status": status, "Question": [{"name": "x", "type": 1}]}
    if with_answer:
        payload["Answer"] = [{"name": "x", "type": 1, "TTL": 60, "data": "1.2.3.4"}]
    return payload


def _make(handler) -> CloudflareDNSProvider:
    return CloudflareDNSProvider(
        timeout=3.0,
        transport=httpx.MockTransport(handler),
    )


def _route(
    ali_status: int = 0, ali_answer: bool = True,
    cf_normal_status: int = 0, cf_security_status: int = 0,
    cf_answer: bool = True, drop_cf: bool = False,
):
    """按端点路由的 handler 工厂：阿里主源 + CF 普通/安全双查询。"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "dns.alidns.com" in url:
            return httpx.Response(200, json=_dns_json(ali_status, ali_answer))
        if drop_cf:
            raise httpx.ConnectError("cf unreachable", request=request)
        if "security.cloudflare-dns.com" in url:
            return httpx.Response(200, json=_dns_json(cf_security_status, cf_answer))
        if "cloudflare-dns.com" in url:
            return httpx.Response(200, json=_dns_json(cf_normal_status, cf_answer))
        raise ValueError(f"未知端点: {url}")

    return handler


class TestDNSPassiveSignal:
    @pytest.mark.asyncio
    async def test_security_blocked_signal(self):
        provider = _make(_route(cf_normal_status=0, cf_security_status=3))
        result = await provider.lookup_url(normalize_url("https://blocked-test.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "security_blocked"
        assert result.data["ali_status"] == 0

    @pytest.mark.asyncio
    async def test_no_block_when_all_resolve(self):
        provider = _make(_route())
        result = await provider.lookup_url(normalize_url("https://normal-test.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "no_block"
        assert result.data["cf_available"] is True

    @pytest.mark.asyncio
    async def test_ali_nxdomain_is_structured_signal(self):
        """主源判定：阿里 NXDOMAIN → signal=nxdomain（不需要 CF 双确认）。"""
        provider = _make(_route(ali_status=3, ali_answer=False))
        result = await provider.lookup_url(normalize_url("https://nonexistent-test.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "nxdomain"
        assert result.data["ali_status"] == 3

    @pytest.mark.asyncio
    async def test_ali_nxdomain_even_when_cf_unreachable(self):
        """国内真实场景：阿里 NXDOMAIN + CF 被墙 → 仍给出 nxdomain（主源不依赖 CF）。"""
        provider = _make(_route(ali_status=3, ali_answer=False, drop_cf=True))
        result = await provider.lookup_url(normalize_url("https://dead-and-walled.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "nxdomain"

    @pytest.mark.asyncio
    async def test_cf_unreachable_honest_degradation(self):
        """CF 不可达但域名可解析 → no_block + 拦截信号缺失声明（诚实降级）。"""
        provider = _make(_route(drop_cf=True))
        result = await provider.lookup_url(normalize_url("https://resolvable.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "no_block"
        assert result.data["cf_available"] is False
        assert result.notes and "拦截信号缺失" in result.notes[0]

    @pytest.mark.asyncio
    async def test_ali_unreachable_is_error(self):
        """主源阿里不可达 → error（存在性信号缺失，被动层诚实失败）。"""

        def handler(request: httpx.Request) -> httpx.Response:
            if "dns.alidns.com" in str(request.url):
                raise httpx.ConnectError("ali down", request=request)
            return httpx.Response(200, json=_dns_json(0))

        provider = _make(handler)
        result = await provider.lookup_url(normalize_url("https://ali-down-test.org/"))
        assert result.status == "error"
        assert result.error.code == "doh_unavailable"
        assert "阿里" in result.error.message

    @pytest.mark.asyncio
    async def test_ali_servfail_is_no_report(self):
        """阿里 SERVFAIL（非 NXDOMAIN 的非零）→ 信号不可用 no_report。"""
        provider = _make(_route(ali_status=2, ali_answer=False))
        result = await provider.lookup_url(normalize_url("https://servfail-test.org/"))
        assert result.status == "no_report"

    @pytest.mark.asyncio
    async def test_no_a_record_is_no_report(self):
        provider = _make(_route(ali_status=0, ali_answer=False))
        result = await provider.lookup_url(normalize_url("https://no-ipv4-test.org/"))
        assert result.status == "no_report"

    @pytest.mark.asyncio
    async def test_timeout_is_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        provider = _make(handler)
        result = await provider.lookup_url(normalize_url("https://slow-dns-test.org/"))
        assert result.status == "error"
        assert result.error.code == "doh_unavailable"

    @pytest.mark.asyncio
    async def test_ip_input_is_skipped(self):
        provider = _make(lambda req: httpx.Response(500))
        result = await provider.lookup_url(normalize_url("http://192.168.1.1/admin"))
        assert result.status == "skipped"

    @pytest.mark.asyncio
    async def test_uses_correct_endpoints(self):
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json=_dns_json(0))

        provider = _make(handler)
        await provider.lookup_url(normalize_url("https://endpoint-test.org/"))
        # 三查询并行：阿里主源 + CF 普通 + CF 安全
        assert any("dns.alidns.com" in u for u in seen)
        assert any("cloudflare-dns.com/dns-query" in u for u in seen)
        assert any("security.cloudflare-dns.com" in u for u in seen)
        assert len(seen) == 3

    @pytest.mark.asyncio
    async def test_cf_double_nxdomain_with_ali_resolvable_is_no_block(self):
        """阿里可解析 + CF 双无解析 → 不作拦截结论（no_block + 声明）。"""
        provider = _make(_route(
            ali_status=0,
            cf_normal_status=3, cf_security_status=3, cf_answer=False,
        ))
        result = await provider.lookup_url(normalize_url("https://cf-odd.org/"))
        assert result.status == "ok"
        assert result.data["signal"] == "no_block"
        assert result.notes and "阿里可解析" in result.notes[0]
