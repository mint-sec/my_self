"""VirusTotal Provider（工作流步骤四）。

关键设计（对应方案第 6 节隐私要求）：
- 只使用 GET /api/v3/urls/{url_id} 查询“已存在的分析报告”，
  从不 POST 提交扫描 —— 避免把用户 URL 主动上传到第三方。
- url_id 在本地计算（base64url），请求中仅携带该 ID 与密钥头。
- 免费配额 4 次/分钟：内置 SQLite 缓存（默认 24h）+ 进程内最小间隔限流。

错误处理（方案第 2 节必须项 9）：
- 超时 / 网络 / 401 / 403 / 429 / 5xx / JSON 解析失败 → 结构化 ProviderError。
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from app.providers.base import BaseProvider, ProviderError, ProviderResult
from app.threat_db import ThreatDB
from app.url_utils import NormalizedUrl

logger = logging.getLogger(__name__)

# 限流等待上限：免费版 4 次/分钟 → 最小间隔 16s，最多再等 20s
MAX_RATE_WAIT_SECONDS = 20.0


def _today_utc() -> str:
    """当日日期键（UTC），用于日配额计数。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")

# 主流/可信引擎关键字（小写子串匹配 engine key）
_REPUTABLE_ENGINE_KEYS = (
    "google", "kaspersky", "eset", "microsoft", "bitdefender", "sophos",
    "fortinet", "trendmicro", "trend micro", "avira", "emsisoft", "mcafee",
    "paloalto", "crowdstrike", "drweb", "gdata", "check point", "checkpoint",
)


def _is_reputable_engine(engine_key: str) -> bool:
    ek = engine_key.lower()
    return any(k in ek for k in _REPUTABLE_ENGINE_KEYS)


@dataclass
class VtSummary:
    """从 VT 原始报告中提取的、供工作流使用的摘要。"""

    stats: dict[str, int] = field(default_factory=dict)
    reputable_malicious: list[str] = field(default_factory=list)  # 标记恶意的主流引擎名
    has_engine_results: bool = False
    last_analysis_date: int | None = None  # epoch 秒
    total_votes: dict[str, int] = field(default_factory=dict)
    url_id: str = ""

    @property
    def total_malicious(self) -> int:
        return int(self.stats.get("malicious", 0))

    @property
    def total_suspicious(self) -> int:
        return int(self.stats.get("suspicious", 0))

    @property
    def reputable_hits(self) -> int:
        return len(self.reputable_malicious)

    def permalink(self) -> str:
        return f"https://www.virustotal.com/gui/url/{self.url_id}"


def summarize_vt_report(data: dict[str, Any], url_id: str) -> VtSummary:
    """解析 VT URL 对象响应；结构异常时抛 ValueError（由调用方映射为 parse_failed）。"""
    attrs = (data or {}).get("data", {}).get("attributes")
    if not isinstance(attrs, dict):
        raise ValueError("missing data.attributes")

    stats = attrs.get("last_analysis_stats") or {}
    if not isinstance(stats, dict):
        stats = {}
    summary = VtSummary(
        stats={k: int(v) for k, v in stats.items() if isinstance(v, (int, float))},
        last_analysis_date=attrs.get("last_analysis_date"),
        total_votes=attrs.get("total_votes") or {},
        url_id=url_id,
    )

    engine_results = attrs.get("last_analysis_results")
    if isinstance(engine_results, dict) and engine_results:
        summary.has_engine_results = True
        for engine_key, res in engine_results.items():
            if isinstance(res, dict) and res.get("category") == "malicious":
                if _is_reputable_engine(str(engine_key)):
                    summary.reputable_malicious.append(str(engine_key))
    return summary


class VirusTotalProvider(BaseProvider):
    """VirusTotal URL 信誉查询（GET-only）。"""

    name = "virustotal"

    def __init__(
        self,
        api_key: str,
        base_url: str,
        timeout: float,
        db: ThreatDB,
        min_interval_seconds: float = 16.0,
        cache_ttl_hours: float = 24.0,
        no_record_ttl_hours: float = 0.5,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout)
        self._db = db
        self._min_interval = max(0.0, min_interval_seconds)
        self._cache_ttl = cache_ttl_hours
        self._no_record_ttl = no_record_ttl_hours
        self._last_call_ts = 0.0
        self._call_lock = asyncio.Lock()
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        # 当日真实调用计数（缓存命中不计），供升级智能体的预算感知使用
        self._calls_today_date = _today_utc()
        self._calls_today = 0

    @property
    def calls_today(self) -> int:
        """当日（UTC）真实发起的 VT API 请求数。"""
        if _today_utc() != self._calls_today_date:
            return 0  # 跨日重置
        return self._calls_today

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                timeout=self._timeout,
                headers={"x-apikey": self._api_key, "accept": "application/json"},
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    async def _respect_rate_limit(self) -> None:
        """保证两次真实调用间隔 ≥ min_interval；超过等待上限则报错。"""
        if self._min_interval <= 0:
            return
        async with self._call_lock:
            now = asyncio.get_event_loop().time()
            wait = self._last_call_ts + self._min_interval - now
            if wait > 0:
                if wait > MAX_RATE_WAIT_SECONDS:
                    raise ProviderError(
                        "rate_limited",
                        "VirusTotal 免费配额限制（4 次/分钟）：请稍后再试",
                    )
                logger.info("VirusTotal 限流：等待 %.1f 秒", wait)
                await asyncio.sleep(wait)
            self._last_call_ts = asyncio.get_event_loop().time()

    async def lookup_url(self, nu: NormalizedUrl) -> ProviderResult:
        # 1) 未配置密钥
        if not self._api_key:
            return ProviderResult(
                status="not_configured",
                error=ProviderError(
                    "not_configured",
                    "未配置 VIRUSTOTAL_API_KEY：外部信誉查询不可用（本地信号仍在检测）",
                ),
            )

        # 2) 查缓存（正常报告 24h；no_report 负缓存短 TTL——防"可疑域重复检测反复扣配额"）
        cached = self._db.cache_get(nu.url_id, self._cache_ttl, self._no_record_ttl)
        if cached is not None:
            if cached.get("_no_record"):
                return ProviderResult(
                    status="no_report", cached=True,
                    notes=["命中本地缓存（近期已确认无 VirusTotal 记录）"],
                )
            return ProviderResult(status="ok", data=cached, cached=True,
                                  notes=["命中本地缓存（24h 内的 VirusTotal 报告）"])

        # 3) 限流
        try:
            await self._respect_rate_limit()
        except ProviderError as exc:
            return ProviderResult(status="error", error=exc)

        # 4) 真实请求（GET-only：查询已有报告，不上传 URL）；当日计数 +1
        today = _today_utc()
        if today != self._calls_today_date:
            self._calls_today_date = today
            self._calls_today = 0
        self._calls_today += 1
        path = f"/api/v3/urls/{quote(nu.url_id, safe='')}"
        try:
            resp = await self._get_client().get(path)
        except httpx.TimeoutException:
            return ProviderResult(
                status="error",
                error=ProviderError("timeout", "VirusTotal 查询超时，本次未能取得外部信誉结果"),
            )
        except httpx.HTTPError as exc:
            return ProviderResult(
                status="error",
                error=ProviderError("network_error", f"VirusTotal 网络请求失败：{type(exc).__name__}"),
            )

        # 5) 状态映射
        if resp.status_code == 200:
            try:
                payload = resp.json()
            except ValueError:
                return ProviderResult(
                    status="error",
                    error=ProviderError("parse_failed", "VirusTotal 返回了无法解析的内容"),
                )
            try:
                summarize_vt_report(payload, nu.url_id)  # 结构校验
            except ValueError:
                return ProviderResult(
                    status="error",
                    error=ProviderError("parse_failed", "VirusTotal 返回的数据结构异常"),
                )
            self._db.cache_put(nu.url_id, payload)
            return ProviderResult(status="ok", data=payload)
        if resp.status_code == 404:
            # 负缓存：no_report 也写入（短 TTL，默认 30 分钟）——
            # 否则"可疑域重复检测"每次都真实消耗配额（用户实测反馈的 bug）
            self._db.cache_put(nu.url_id, {ThreatDB.NO_RECORD_FLAG: True})
            return ProviderResult(status="no_report")
        if resp.status_code == 401:
            return ProviderResult(
                status="error",
                error=ProviderError("auth_failed", "VirusTotal API 密钥无效（401）"),
            )
        if resp.status_code == 403:
            return ProviderResult(
                status="error",
                error=ProviderError("forbidden", "VirusTotal 拒绝访问（403，可能配额耗尽或权限不足）"),
            )
        if resp.status_code == 429:
            return ProviderResult(
                status="error",
                error=ProviderError("rate_limited", "VirusTotal 请求频率超限（429，免费版 4 次/分钟）"),
            )
        if resp.status_code >= 500:
            return ProviderResult(
                status="error",
                error=ProviderError("service_error", f"VirusTotal 服务端错误（HTTP {resp.status_code}）"),
            )
        return ProviderResult(
            status="error",
            error=ProviderError("unexpected_status", f"VirusTotal 返回意外状态码 HTTP {resp.status_code}"),
        )
