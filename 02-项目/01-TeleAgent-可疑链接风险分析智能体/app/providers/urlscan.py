"""urlscan.io Provider（V3 第二情报源：页面级证据）。

与 VirusTotal 的互补关系（实测验证的设计依据）：
- VT：URL 级历史信誉快照（引擎投票），但不知道页面长什么样；
- urlscan：真实渲染过页面的扫描记录 → 页面截图、最终落地页（重定向链）、
  页面级引擎结论（verdicts.overall）——恰好覆盖"假人机验证 + cmd 脚本诱导"
  这类必须看到页面才能发现的威胁形态。

调用链（两步，实测探明）：
    1. GET /api/v1/search/?q=page.url:"..." OR task.url:"..." → 拿最新扫描的 _id
       （search 端点返回的 verdicts 在免费计划下为空，不能直接用）
    2. GET /api/v1/result/{uuid}/ → 完整数据（verdicts.overall.malicious、
       page.url 落地页、screenshot 截图、task.time 扫描时间）

隐私边界（与 VT 的 GET-only 策略一致）：
- 只查询 urlscan 数据库中已有的公开扫描记录（GET search / GET result），
  从不 POST 提交扫描——即"我们不访问页面，但可以引用权威方访问过的证据"。

免费计划边界（P0 实测，2026-10）：
- 带密钥 search 覆盖最近 90 天；匿名仅 30 天
- verdicts.overall.malclusive 过滤字段 403（计划限制）→ 按记录内 verdicts 读
- result 端点需要密钥；search 匿名可用
- 新钓鱼站可能零扫描记录（覆盖率 ≠ VT，故仅作第二源）

错误处理（与其他 Provider 一致）：
- 401/403 密钥问题 / 429 限流 / 5xx 服务错误 / 超时 / 解析失败 → 结构化 ProviderError
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.providers.base import BaseProvider, ProviderError, ProviderResult
from app.threat_db import ThreatDB
from app.url_utils import NormalizedUrl

logger = logging.getLogger(__name__)

# 免费计划限流较宽松，但保守起见仍做最小间隔（秒）
MIN_INTERVAL_SECONDS = 1.0
MAX_RATE_WAIT_SECONDS = 5.0

# 扫描记录被认为太旧的天数（页面级证据时效比 VT 快照更重要）
URLSCAN_STALE_DAYS = 30


@dataclass
class UrlscanSummary:
    """从 urlscan result 中提取的、供工作流使用的摘要。"""

    uuid: str = ""
    scan_url: str = ""            # 提交扫描的 URL（task.url）
    final_page_url: str = ""      # 最终落地页（page.url，可能与提交 URL 不同）
    malicious: bool | None = None  # 页面级引擎结论（None=记录无结论）
    suspicious: bool | None = None
    score: int | None = None
    scan_time: str | None = None  # ISO 时间
    screenshot_url: str | None = None
    page_server: str | None = None
    page_country: str | None = None
    search_total: int = 0         # search 命中的总扫描条数
    has_verdicts: bool = False
    categories: list[str] = field(default_factory=list)  # 引擎威胁分类（如 phishing）
    brands: list[str] = field(default_factory=list)      # 被仿冒品牌（如 roblox）

    @property
    def result_url(self) -> str:
        return f"https://urlscan.io/result/{self.uuid}/" if self.uuid else ""

    @property
    def is_stale(self) -> bool:
        if not self.scan_time:
            return True
        try:
            from datetime import datetime, timezone
            t = datetime.fromisoformat(self.scan_time.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - t).total_seconds() / 86400
            return age_days > URLSCAN_STALE_DAYS
        except ValueError:
            return True


def summarize_urlscan_result(
    result_payload: dict[str, Any], search_total: int = 0
) -> UrlscanSummary:
    """解析 /result/{uuid}/ 响应。结构异常抛 ValueError（调用方映射 parse_failed）。

    实测发现（2026-10）：result 端点的响应**不含 _id 字段**（uuid 只在请求
    URL 路径中）；screenshot 可能为 null（需从 search 结果回填或按规律构造）。
    因此 Provider 会把 uuid 注入为 payload["_uuid"]，截图回填到 payload["screenshot"]。
    """
    if not isinstance(result_payload, dict):
        raise ValueError("result payload is not a dict")
    # uuid 解析优先级：Provider 注入的 _uuid > 原生 _id（兼容旧缓存）
    uuid = str(result_payload.get("_uuid") or result_payload.get("_id") or "").strip()
    if not uuid:
        raise ValueError("missing uuid (_uuid/_id)")
    task = result_payload.get("task") or {}
    page = result_payload.get("page") or {}
    verdicts = ((result_payload.get("verdicts") or {}).get("overall")) or {}

    has_verdicts = isinstance(verdicts.get("malicious"), bool)
    categories = [str(x) for x in (verdicts.get("categories") or []) if x][:5]
    brands = [str(x) for x in (verdicts.get("brands") or []) if x][:5]

    # 截图：result.screenshot（可能 None）> Provider 回填值 > 按规律构造
    screenshot = result_payload.get("screenshot") or None
    if not screenshot:
        screenshot = f"https://urlscan.io/screenshots/{uuid}.png"

    return UrlscanSummary(
        uuid=uuid,
        scan_url=str(task.get("url") or ""),
        final_page_url=str(page.get("url") or ""),
        malicious=verdicts.get("malicious") if has_verdicts else None,
        suspicious=verdicts.get("suspicious") if has_verdicts else None,
        score=verdicts.get("score") if has_verdicts else None,
        scan_time=task.get("time"),
        screenshot_url=screenshot,
        page_server=page.get("server") or None,
        page_country=page.get("country") or None,
        search_total=search_total,
        has_verdicts=has_verdicts,
        categories=categories,
        brands=brands,
    )


class UrlscanProvider(BaseProvider):
    """urlscan.io 页面级证据查询（GET-only：search + result 两步）。"""

    name = "urlscan"

    def __init__(
        self,
        api_key: str,
        base_url: str,
        timeout: float,
        db: ThreatDB,
        cache_ttl_hours: float = 24.0,
        no_record_ttl_hours: float = 0.5,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout)
        self._db = db
        self._cache_ttl = cache_ttl_hours
        self._no_record_ttl = no_record_ttl_hours
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._last_call_ts = 0.0
        self._call_lock = asyncio.Lock()
        # 当日真实请求计数（search + result 各计一次）
        self._calls_today: int = 0

    @property
    def calls_today(self) -> int:
        return self._calls_today

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {"accept": "application/json"}
            if self._api_key:
                headers["API-Key"] = self._api_key
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                timeout=self._timeout,
                headers=headers,
                follow_redirects=True,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    def _reset_client(self, api_key: str) -> None:
        """BYO Key 热重载：换密钥后强制重建 client。"""
        self._api_key = api_key
        self._client = None  # 惰性重建

    async def _respect_rate_limit(self) -> None:
        if MIN_INTERVAL_SECONDS <= 0:
            return
        async with self._call_lock:
            now = asyncio.get_event_loop().time()
            wait = self._last_call_ts + MIN_INTERVAL_SECONDS - now
            if wait > 0:
                if wait > MAX_RATE_WAIT_SECONDS:
                    raise ProviderError("rate_limited", "urlscan 请求频率限制，请稍后再试")
                await asyncio.sleep(wait)
            self._last_call_ts = asyncio.get_event_loop().time()

    async def lookup_url(self, nu: NormalizedUrl) -> ProviderResult:
        # 1) 未配置密钥：search 匿名也可用，但 result 端点必须密钥 → 整体不可用
        if not self._api_key:
            return ProviderResult(
                status="not_configured",
                error=ProviderError(
                    "not_configured",
                    "未配置 URLSCAN_API_KEY：页面级证据查询不可用（其余检测不受影响）",
                ),
            )

        # 2) 缓存（缓存的是 result payload + search_total；
        #    no_report 负缓存短 TTL——防"可疑域重复检测反复扣配额"）
        cached = self._db.urlscan_cache_get(nu.url_id, self._cache_ttl, self._no_record_ttl)
        if cached is not None:
            if cached.get("_no_record"):
                return ProviderResult(
                    status="no_report", cached=True,
                    notes=["命中本地缓存（近期已确认无 urlscan 扫描记录）"],
                )
            return ProviderResult(
                status="ok", data=cached, cached=True,
                notes=["命中本地缓存（24h 内的 urlscan 扫描记录）"],
            )

        # 3) 两步调用链
        try:
            await self._respect_rate_limit()
        except ProviderError as exc:
            return ProviderResult(status="error", error=exc)

        # ---- 3a. search：精确 URL 查询（page.url OR task.url）----
        query = f'page.url:"{nu.normalized_url}" OR task.url:"{nu.normalized_url}"'
        self._calls_today += 1
        try:
            resp = await self._get_client().get(
                "/api/v1/search/", params={"q": query, "size": "5"}
            )
        except httpx.TimeoutException:
            return ProviderResult(
                status="error",
                error=ProviderError("timeout", "urlscan 搜索超时，页面级证据本次未取得"),
            )
        except httpx.HTTPError as exc:
            return ProviderResult(
                status="error",
                error=ProviderError("network_error", f"urlscan 网络请求失败：{type(exc).__name__}"),
            )

        if resp.status_code == 429:
            return ProviderResult(
                status="error",
                error=ProviderError("rate_limited", "urlscan 请求频率超限（429）"),
            )
        if resp.status_code in (401, 403):
            return ProviderResult(
                status="error",
                error=ProviderError(
                    "auth_failed", f"urlscan 密钥无效或权限不足（HTTP {resp.status_code}）"
                ),
            )
        if resp.status_code >= 500:
            return ProviderResult(
                status="error",
                error=ProviderError("service_error", f"urlscan 服务端错误（HTTP {resp.status_code}）"),
            )
        if resp.status_code != 200:
            return ProviderResult(
                status="error",
                error=ProviderError("unexpected_status", f"urlscan 返回意外状态码 HTTP {resp.status_code}"),
            )

        try:
            search_data = resp.json()
        except ValueError:
            return ProviderResult(
                status="error",
                error=ProviderError("parse_failed", "urlscan 搜索返回了无法解析的内容"),
            )

        results = search_data.get("results") or []
        total = search_data.get("total") or 0
        if not results:
            # 没有任何扫描记录：no_report（≠安全，页面级证据缺失）
            # 负缓存（短 TTL）：否则可疑域重复检测每次都真实消耗 search 请求
            self._db.urlscan_cache_put(nu.url_id, {ThreatDB.NO_RECORD_FLAG: True})
            return ProviderResult(
                status="no_report",
                notes=[f"搜索覆盖期内（约 90 天）无该 URL 的扫描记录（命中 0/{total}）"],
            )

        # 取最新一条（results 默认按时间倒序）
        latest = results[0]
        uuid = latest.get("_id")
        if not uuid:
            return ProviderResult(
                status="error",
                error=ProviderError("parse_failed", "urlscan 搜索结果缺少扫描 ID"),
            )

        # ---- 3b. result：完整数据（verdicts 只在这里有值）----
        try:
            await self._respect_rate_limit()
        except ProviderError as exc:
            return ProviderResult(status="error", error=exc)

        self._calls_today += 1
        try:
            resp2 = await self._get_client().get(f"/api/v1/result/{uuid}/")
        except httpx.TimeoutException:
            return ProviderResult(
                status="error",
                error=ProviderError("timeout", "urlscan 结果详情超时，页面级证据本次未取得"),
            )
        except httpx.HTTPError as exc:
            return ProviderResult(
                status="error",
                error=ProviderError("network_error", f"urlscan 结果请求失败：{type(exc).__name__}"),
            )

        if resp2.status_code == 429:
            return ProviderResult(
                status="error",
                error=ProviderError("rate_limited", "urlscan 请求频率超限（429）"),
            )
        if resp2.status_code == 404:
            # 负缓存（与 search 无结果同策略）：记录已不存在 → 短时间内不再重查
            self._db.urlscan_cache_put(nu.url_id, {ThreatDB.NO_RECORD_FLAG: True})
            return ProviderResult(
                status="no_report",
                notes=["扫描记录已不存在（可能被提交者删除）"],
            )
        if resp2.status_code in (401, 403):
            return ProviderResult(
                status="error",
                error=ProviderError(
                    "auth_failed", f"urlscan 密钥无效或权限不足（HTTP {resp2.status_code}）"
                ),
            )
        if resp2.status_code != 200:
            return ProviderResult(
                status="error",
                error=ProviderError("service_error", f"urlscan 结果端点错误（HTTP {resp2.status_code}）"),
            )

        try:
            result_payload = resp2.json()
        except ValueError:
            return ProviderResult(
                status="error",
                error=ProviderError("parse_failed", "urlscan 结果返回了无法解析的内容"),
            )

        # 3c. 注入 uuid（result 响应不含 _id，实测）→ 校验 → 截图回填 → 缓存
        #     注意顺序：必须先注入 _uuid 再调 summarize（校验依赖 uuid 存在）
        result_payload["_uuid"] = uuid
        try:
            summary = summarize_urlscan_result(result_payload, search_total=total)
        except ValueError:
            return ProviderResult(
                status="error",
                error=ProviderError("parse_failed", "urlscan 结果数据结构异常"),
            )

        # 4) 缓存并返回（附 search_total 与截图回填：result.screenshot 可能为 null，
        #    回填 search 结果的完整截图 URL，都没有则用 summarize 构造的地址）
        payload = dict(result_payload)
        payload["_search_total"] = total
        if not payload.get("screenshot"):
            payload["screenshot"] = (
                latest.get("screenshot") or summary.screenshot_url
            )
        self._db.urlscan_cache_put(nu.url_id, payload)
        return ProviderResult(status="ok", data=payload)
