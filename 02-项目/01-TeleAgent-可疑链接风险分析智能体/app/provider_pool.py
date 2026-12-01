"""按用户的 Provider 池（V5）：BYO Key 路由 + 平台 key 兜底。

行为：
- 用户未配置任何 key（体验模式）→ 用平台 Provider（app.state.vt/urlscan，
  即服务器 .env 的 key），外查消耗体验桶；
- 用户配置了 key → 构造该用户专属的 Provider 实例（独立限流计时，天然满足
  VT 4 次/分钟 per-key），外查不消耗体验桶；
- 实例按 user_id 缓存复用（保留 httpx client 与限流状态）；用户改 key 后
  下次请求自动重建；缓存（vt_cache/urlscan_cache 表）按 URL 共享，与 key 无关。

容量说明：<500 用户规模下每个实例仅一个 httpx client + 计数器（KB 级），
不做 LRU 回收（P1 可加空闲清理）。DeepSeek key 不需要池：走 Settings 快照。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from app.config import Settings
from app.providers.urlscan import UrlscanProvider
from app.providers.virustotal import VirusTotalProvider
from app.threat_db import ThreatDB
from app.user_store import UserStore

logger = logging.getLogger(__name__)


@dataclass
class ResolvedProviders:
    """一次请求解析出的 Provider 集合 + 路由说明。"""

    vt: VirusTotalProvider
    urlscan: UrlscanProvider
    deepseek_key: str          # "" = 无 AI
    mode: str                  # "platform"（体验模式，扣桶） / "byo"（自有 key）
    # 每个 source 究竟是不是平台实例：扣费只针对平台实例。
    # 只按 mode 判断会漏掉"只配了一部分 key"的情况——未配的源仍在用平台 key，
    # 却因为 mode=byo 而完全不计费，等于绕过体验桶（V6-4 修复）。
    vt_from_platform: bool = True
    urlscan_from_platform: bool = True
    deepseek_from_platform: bool = True

    @property
    def is_byo(self) -> bool:
        return self.mode == "byo"

    @property
    def uses_platform_external(self) -> bool:
        """本次是否还会占用平台的外查配额（任一源由平台提供即为真）。"""
        return self.vt_from_platform or self.urlscan_from_platform


class ProviderPool:
    def __init__(self, settings: Settings, db: ThreatDB, store: UserStore) -> None:
        self._s = settings
        self._db = db
        self._store = store
        self._vt: dict[int, VirusTotalProvider] = {}
        self._urlscan: dict[int, UrlscanProvider] = {}

    def resolve(
        self, user_id: int | None,
        platform_vt: VirusTotalProvider,
        platform_urlscan: UrlscanProvider,
    ) -> ResolvedProviders:
        """按用户 key 配置解析 Provider（无 key 或匿名 → 平台实例）。"""
        if user_id is None:
            return ResolvedProviders(
                platform_vt, platform_urlscan,
                self._s.deepseek_api_key, "platform",
            )
        keys = self._store.get_user_keys(user_id)
        vt_key = keys.get("VIRUSTOTAL_API_KEY", "")
        us_key = keys.get("URLSCAN_API_KEY", "")
        ds_key = keys.get("DEEPSEEK_API_KEY", "")

        has_any = bool(vt_key or us_key or ds_key)
        if not has_any:
            return ResolvedProviders(
                platform_vt, platform_urlscan,
                self._s.deepseek_api_key, "platform",
            )

        # BYO：逐项路由（用户只配了部分 key 时，未配项回退平台实例）
        vt = self._get_vt(user_id, vt_key) if vt_key else platform_vt
        urlscan = (
            self._get_urlscan(user_id, us_key) if us_key else platform_urlscan
        )
        # DeepSeek：用户没配则回退平台 key（AI 是体验的一部分，但桶照扣）
        return ResolvedProviders(
            vt, urlscan, ds_key or self._s.deepseek_api_key, "byo",
            vt_from_platform=not vt_key,
            urlscan_from_platform=not us_key,
            deepseek_from_platform=not ds_key,
        )

    def _get_vt(self, user_id: int, api_key: str) -> VirusTotalProvider:
        existing = self._vt.get(user_id)
        if existing is not None and existing._api_key == api_key:  # noqa: SLF001
            return existing
        if existing is not None:
            import asyncio

            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    loop.create_task(existing.aclose())  # 异步关闭旧实例
                else:
                    loop.run_until_complete(existing.aclose())
            except Exception:  # 关闭失败不影响新实例创建
                logger.debug("旧 VT Provider 关闭失败（忽略）")
        provider = VirusTotalProvider(
            api_key=api_key,
            base_url=self._s.virustotal_base_url,
            timeout=self._s.request_timeout_seconds,
            db=self._db,
            min_interval_seconds=self._s.vt_min_interval_seconds,
            cache_ttl_hours=self._s.vt_cache_ttl_hours,
            no_record_ttl_hours=self._s.no_record_cache_ttl_minutes / 60.0,
        )
        self._vt[user_id] = provider
        return provider

    def _get_urlscan(self, user_id: int, api_key: str) -> UrlscanProvider:
        existing = self._urlscan.get(user_id)
        if existing is not None and existing._api_key == api_key:  # noqa: SLF001
            return existing
        if existing is not None:
            import asyncio

            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    loop.create_task(existing.aclose())
                else:
                    loop.run_until_complete(existing.aclose())
            except Exception:
                logger.debug("旧 urlscan Provider 关闭失败（忽略）")
        provider = UrlscanProvider(
            api_key=api_key,
            base_url=self._s.urlscan_base_url,
            timeout=self._s.request_timeout_seconds,
            db=self._db,
            cache_ttl_hours=self._s.urlscan_cache_ttl_hours,
            no_record_ttl_hours=self._s.no_record_cache_ttl_minutes / 60.0,
        )
        self._urlscan[user_id] = provider
        return provider

    async def aclose_all(self) -> None:
        for provider in self._vt.values():
            try:
                await provider.aclose()
            except Exception:
                pass
        for provider in self._urlscan.values():
            try:
                await provider.aclose()
            except Exception:
                pass
        self._vt.clear()
        self._urlscan.clear()
