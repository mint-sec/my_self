"""RDAP Provider 测试（MockTransport，不发起真实请求）。"""

from __future__ import annotations

import json

import httpx
import pytest

from app.providers.rdap import (
    REGISTRY_RDAP,
    RdapProvider,
    extract_registration_date,
    registry_url,
)
from app.url_utils import normalize_url


def _rdap_payload(days_ago: float) -> dict:
    from datetime import datetime, timedelta, timezone
    reg = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {
        "objectClassName": "domain",
        "events": [
            {"eventAction": "registration", "eventDate": reg.isoformat()},
            {"eventAction": "expiration",
             "eventDate": (reg + timedelta(days=3650)).isoformat()},
        ],
    }


def _make(handler) -> RdapProvider:
    return RdapProvider(timeout=3.0, transport=httpx.MockTransport(handler))


class TestExtract:
    def test_registration_extracted(self):
        payload = {"events": [
            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2021-01-01T00:00:00Z"},
        ]}
        dt = extract_registration_date(payload)
        assert dt is not None and dt.year == 2020

    def test_missing_events(self):
        assert extract_registration_date({}) is None
        assert extract_registration_date({"events": []}) is None

    def test_malformed_date(self):
        payload = {"events": [{"eventAction": "registration", "eventDate": "not-a-date"}]}
        assert extract_registration_date(payload) is None


class TestRdapProvider:
    @pytest.mark.asyncio
    async def test_aged_domain(self):
        provider = _make(lambda req: httpx.Response(200, json=_rdap_payload(3000)))
        nu = normalize_url("https://old-site.org/")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        assert result.data["is_new"] is False
        assert result.data["age_days"] > 2000
        assert result.data["registered_domain"] == "old-site.org"

    @pytest.mark.asyncio
    async def test_new_domain_flagged(self):
        provider = _make(lambda req: httpx.Response(200, json=_rdap_payload(5)))
        nu = normalize_url("https://fresh-site.org/page")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        assert result.data["is_new"] is True
        assert result.data["age_days"] < 30

    @pytest.mark.asyncio
    async def test_404_is_no_report(self):
        provider = _make(lambda req: httpx.Response(404, json={"errorCode": 404}))
        nu = normalize_url("https://unknown-registrant.org/")
        result = await provider.lookup_url(nu)
        assert result.status == "no_report"

    @pytest.mark.asyncio
    async def test_no_registration_event_is_no_report(self):
        provider = _make(lambda req: httpx.Response(200, json={"events": []}))
        nu = normalize_url("https://partial-data.org/")
        result = await provider.lookup_url(nu)
        assert result.status == "no_report"
        assert result.notes

    @pytest.mark.asyncio
    async def test_network_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)
        provider = _make(handler)
        nu = normalize_url("https://rdap-down.org/")
        result = await provider.lookup_url(nu)
        assert result.status == "error"
        assert result.error.code == "rdap_unavailable"

    @pytest.mark.asyncio
    async def test_malformed_json_is_error(self):
        provider = _make(lambda req: httpx.Response(200, text="not json"))
        nu = normalize_url("https://bad-json.org/")
        result = await provider.lookup_url(nu)
        assert result.status == "error"
        assert result.error.code == "rdap_parse_failed"

    @pytest.mark.asyncio
    async def test_ip_is_skipped(self):
        provider = _make(lambda req: httpx.Response(200, json={}))
        nu = normalize_url("http://10.0.0.1/")
        result = await provider.lookup_url(nu)
        assert result.status == "skipped"

    @pytest.mark.asyncio
    async def test_com_cn_queries_three_labels(self):
        asked: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(str(request.url))
            return httpx.Response(200, json=_rdap_payload(100))

        provider = _make(handler)
        nu = normalize_url("https://www.example.com.cn/")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        assert result.data["registered_domain"] == "example.com.cn"
        assert any("example.com.cn" in u for u in asked)

    @pytest.mark.asyncio
    async def test_subdomain_queries_registrable_domain(self):
        asked: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(str(request.url))
            return httpx.Response(200, json=_rdap_payload(100))

        provider = _make(handler)
        nu = normalize_url("https://deep.sub.example.org/path")
        result = await provider.lookup_url(nu)
        assert result.status == "ok"
        assert result.data["registered_domain"] == "example.org"  # 不查 deep.sub.example.org
        assert json.dumps("deep.sub.example.org") not in json.dumps(asked)


class TestRegistryTable:
    """注册局地址表必须与 IANA bootstrap 一致（2026-10-28 实测事故的回归测试）。

    事故回顾：旧表里 "top"/"live"/"me" 指向不存在的主机名（解析失败），
    "info"/"xyz"/"app"/"dev"/"tv"/"cc" 路径错误（注册局返回 404，被误读为
    「注册局无此域名」）。实证 abc.xyz 经旧地址 404、经 IANA 地址 200。
    """

    def test_registry_url_normalizes_trailing_slash(self):
        """基地址带不带尾斜杠都要拼出同一个正确 URL。"""
        assert registry_url("https://rdap.verisign.com/com/v1/", "a.com") == \
            "https://rdap.verisign.com/com/v1/domain/a.com"
        assert registry_url("https://rdap.verisign.com/com/v1", "a.com") == \
            "https://rdap.verisign.com/com/v1/domain/a.com"

    @pytest.mark.parametrize("tld,host", [
        ("com", "rdap.verisign.com"),
        ("net", "rdap.verisign.com"),
        ("cc", "tld-rdap.verisign.com"),
        ("tv", "rdap.nic.tv"),
        ("org", "rdap.publicinterestregistry.org"),
        ("info", "rdap.identitydigital.services"),
        ("live", "rdap.identitydigital.services"),
        ("io", "rdap.identitydigital.services"),
        ("xyz", "rdap.centralnic.com"),
        ("top", "rdap.zdnsgtld.com"),
        ("app", "pubapi.registry.google"),
        ("dev", "pubapi.registry.google"),
    ])
    def test_tld_maps_to_iana_host(self, tld, host):
        from urllib.parse import urlsplit
        assert tld in REGISTRY_RDAP, f"{tld} 缺失映射"
        assert urlsplit(REGISTRY_RDAP[tld]).hostname == host

    @pytest.mark.parametrize("dead_host", [
        "rdap.nic.top", "rdap.nic.live", "rdap.nic.me", "www.registry.google",
    ])
    def test_known_bad_hosts_removed(self, dead_host):
        """这些主机名不存在或不可达，绝不能回到表里。"""
        assert all(dead_host not in base for base in REGISTRY_RDAP.values())

    def test_all_entries_are_https(self):
        assert all(base.startswith("https://") for base in REGISTRY_RDAP.values())
