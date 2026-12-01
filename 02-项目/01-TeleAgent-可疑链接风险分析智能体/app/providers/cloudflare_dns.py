"""Tier 2a：DNS 被动信号（免费、无密钥、不接触目标服务器）。

双源设计（V4-9，2026-10 实测驱动）：
- **主源：阿里公共 DoH**（dns.alidns.com，国内直连 0.06s 稳定可达）
  → 承担域名存在性判定（NXDOMAIN 结构化信号）；
- **副源：Cloudflare 安全 DNS 双查询**（普通 1.1.1.1 vs 拦截 1.1.1.2）
  → 唯一承担"恶意域名拦截"信号；境外网络不可达时诚实降级（归入 unknowns）。

实测背景：Cloudflare 系端点在国内直连网络被墙（TLS 握手失败、安全 DoH 10s 超时），
曾导致被动层整体 error、死链硬规则失效。阿里/腾讯 DoH 国内直连稳定且 NXDOMAIN
语义真实可用，但**无"安全 DNS 拦截"语义**——两源职责因此分离，各自诚实降级。

信号语义：
- alidns NXDOMAIN → 域名不存在的结构化信号（signal=nxdomain，配合 RDAP 无记录
  触发"链接无效"硬规则；内网/专用域名不适用）
- 普通(1.1.1.1)可解析 + 安全(1.1.1.2)拒答 → Cloudflare 恶意域名库命中
  （signal=security_blocked，域名级可疑信号）
- 阿里可解析 + Cloudflare 不可达 → signal=no_block（拦截信号缺失已声明，见 notes）
- 阿里 NOERROR 无 A 记录 / 双 CF SERVFAIL 等 → 信号不可用（no_report）

隐私特点：DNS 查询不接触被检测网站的服务器（攻击者无法察觉被检测），
仅向公共 DoH 端点（阿里/Cloudflare）发出域名解析查询。
"""

from __future__ import annotations

import asyncio
import logging

import httpx

from app.providers.base import BaseProvider, ProviderError, ProviderResult
from app.url_utils import NormalizedUrl

logger = logging.getLogger(__name__)

ALI_DOH = "https://dns.alidns.com/resolve"
CF_NORMAL_DOH = "https://cloudflare-dns.com/dns-query"
CF_SECURITY_DOH = "https://security.cloudflare-dns.com/dns-query"


class CloudflareDNSProvider(BaseProvider):
    """DNS 被动信号：阿里 DoH 存在性主源 + Cloudflare 拦截副源。

    类名保留 cloudflare_dns（历史兼容：sources 展示名与既有测试引用），
    信号职责已拆分见模块头。
    """

    name = "cloudflare_dns"

    def __init__(
        self,
        timeout: float = 6.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._timeout = httpx.Timeout(timeout)
        self._transport = transport
        self._client = client
        self._own_client = client is None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                headers={"accept": "application/dns-json"},
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    async def _query(self, base_url: str, hostname: str) -> dict | None:
        """单次 DoH 查询；失败返回 None（不抛异常）。"""
        try:
            resp = await self._get_client().get(
                base_url, params={"name": hostname, "type": "A"}
            )
            if resp.status_code != 200:
                return None
            return resp.json()
        except (httpx.HTTPError, ValueError):
            return None

    async def lookup_url(self, nu: NormalizedUrl) -> ProviderResult:
        if nu.is_ip:
            return ProviderResult(status="skipped", notes=["IP 直连不适用 DNS 拦截信号"])

        # 三查询并行：阿里（存在性）+ CF 普通 + CF 安全（拦截对比）
        ali_task = self._query(ALI_DOH, nu.hostname)
        cf_normal_task = self._query(CF_NORMAL_DOH, nu.hostname)
        cf_security_task = self._query(CF_SECURITY_DOH, nu.hostname)
        ali, cf_normal, cf_security = await asyncio.gather(
            ali_task, cf_normal_task, cf_security_task
        )

        # ---- 主源：阿里 DoH 存在性判定 ----
        # 阿里不可达（国内网络异常）→ 信号缺失，诚实 error（被动层主源失效）
        if ali is None:
            return ProviderResult(
                status="error",
                error=ProviderError(
                    "doh_unavailable",
                    "阿里公共 DNS 查询失败（网络或超时），域名存在性信号缺失",
                ),
            )
        ali_status = int(ali.get("Status", -1))

        # 阿里 NXDOMAIN → 域名不存在结构化信号（唯一主源结论，不再要求双源一致）
        if ali_status == 3:
            return ProviderResult(
                status="ok",
                data={"signal": "nxdomain", "ali_status": ali_status},
            )

        # 阿里 NOERROR 无 A 记录：域名存在但无 IPv4（可能纯 IPv6/CDN 规则）
        if ali_status == 0 and not ali.get("Answer"):
            return ProviderResult(
                status="no_report",
                notes=["域名无 A 记录，DNS 拦截信号不可用"],
            )

        # 阿里其他非零状态（SERVFAIL 等）→ 存在性信号不可用
        if ali_status != 0:
            return ProviderResult(
                status="no_report",
                notes=["阿里 DNS 返回异常状态码，域名存在性信号不可用"],
            )

        # ---- 副源：Cloudflare 拦截信号（阿里已确认域名存在） ----
        if cf_normal is None and cf_security is None:
            # CF 双查询均不可达（境外网络受限）→ 拦截信号缺失，诚实声明
            return ProviderResult(
                status="ok",
                data={"signal": "no_block", "ali_status": ali_status,
                      "cf_available": False},
                notes=["Cloudflare 安全 DNS 不可达，恶意域名拦截信号缺失（不代表未拦截）"],
            )

        cf_normal_status = int(cf_normal.get("Status", -1)) if cf_normal else None
        cf_security_status = int(cf_security.get("Status", -1)) if cf_security else None

        # 普通可解析 + 安全拒答 → Cloudflare 恶意域名库命中（域名级可疑信号）
        if (
            cf_normal_status == 0
            and cf_security_status is not None
            and cf_security_status != 0
        ):
            return ProviderResult(
                status="ok",
                data={"signal": "security_blocked", "ali_status": ali_status,
                      "normal_status": cf_normal_status,
                      "security_status": cf_security_status},
            )

        # CF 侧双无解析但阿里可解析：仅 CF 覆盖差异（罕见），不作拦截结论
        if (
            cf_normal_status is not None and cf_normal_status != 0
            and cf_security_status is not None and cf_security_status != 0
        ):
            return ProviderResult(
                status="ok",
                data={"signal": "no_block", "ali_status": ali_status,
                      "cf_available": True},
                notes=["Cloudflare 双端点均无解析但阿里可解析，拦截信号按未命中处理"],
            )

        # 默认：未命中拦截（CF 可用与否已如实标注）
        return ProviderResult(
            status="ok",
            data={"signal": "no_block", "ali_status": ali_status,
                  "cf_available": cf_normal is not None or cf_security is not None},
        )

    async def aclose(self) -> None:
        if self._own_client and self._client is not None and not self._client.is_closed:
            await self._client.aclose()
