"""CLI 入口：`python -m app.cli <url> [--deep] [--full]`（skill 形态的引擎调用通道）。

设计要点（对话壳 + 本地引擎架构）：
- 判定全部由引擎完成（250 个测试保护的硬规则与降级路径），CLI 只做 I/O；
- 输出为单个 JSON（stdout），供 skill 的对话层解析与解读；
- 密钥模式随报告输出（免密钥模式时 skill 会向用户说明能力边界并引导 BYO Key）；
- BYO Key 优先级与 Web 版一致：SQLite app_config（用户自填） > .env / 环境变量；
- 日志走 stderr 且默认 WARNING，stdout 保持纯 JSON；
- 进程内限流计数每次归零（新进程），SQLite 24h 缓存仍然兜底——
  高频批量检测请改用常驻服务（python -m app）+ HTTP 接口。

用法：
    python -m app.cli https://example.com/
    python -m app.cli https://example.com/ --deep     # 深度检测（全源查询）
    python -m app.cli https://example.com/ --full     # 输出完整报告 JSON
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from typing import Any

from app import __version__
from app.config import settings
from app.config_store import ConfigStore
from app.providers.base import BaseProvider
from app.providers.cloudflare_dns import CloudflareDNSProvider
from app.providers.rdap import RdapProvider
from app.providers.urlscan import UrlscanProvider
from app.providers.virustotal import VirusTotalProvider
from app.schemas import Report
from app.threat_db import ThreatDB
from app.url_utils import UrlValidationError
from app.workflow import analyze

# stdout 只输出结果 JSON；httpx 等库的 INFO 日志全部压掉
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    stream=sys.stderr,
)


def _build_providers(
    db: ThreatDB, store: ConfigStore
) -> tuple[VirusTotalProvider, UrlscanProvider, CloudflareDNSProvider, RdapProvider, dict[str, bool]]:
    """按 BYO Key 优先级构造全部 Provider（与 Web 版 lifespan 相同逻辑）。"""
    vt_key = (store.get("VIRUSTOTAL_API_KEY") or settings.virustotal_api_key).strip()
    us_key = (store.get("URLSCAN_API_KEY") or settings.urlscan_api_key).strip()
    ds_key = (store.get("DEEPSEEK_API_KEY") or settings.deepseek_api_key).strip()

    vt = VirusTotalProvider(
        api_key=vt_key,
        base_url=settings.virustotal_base_url,
        timeout=settings.request_timeout_seconds,
        db=db,
        min_interval_seconds=settings.vt_min_interval_seconds,
        cache_ttl_hours=settings.vt_cache_ttl_hours,
    )
    urlscan = UrlscanProvider(
        api_key=us_key,
        base_url=settings.urlscan_base_url,
        timeout=settings.request_timeout_seconds,
        db=db,
        cache_ttl_hours=settings.urlscan_cache_ttl_hours,
    )
    cf = CloudflareDNSProvider(timeout=6.0)
    rdap = RdapProvider(timeout=6.0)
    mode = {
        "virustotal": bool(vt_key),
        "urlscan": bool(us_key),
        "deepseek": bool(ds_key),
        "engine_version": __version__,
    }
    return vt, urlscan, cf, rdap, mode


def _compact_report(report: Report) -> dict[str, Any]:
    """紧凑视图：保留判定/解释/证据/来源/建议全量，trace 只留决策链核心字段。"""
    data = report.model_dump()
    data["trace"] = [
        {
            "step": t["step"],
            "stage": t["stage"],
            "actor": t["actor"],
            "decision": t.get("decision") or "",
            "reason": t.get("reason") or "",
        }
        for t in data.get("trace", [])
    ]
    return data


async def run_check(
    raw_input: str,
    deep_scan: bool = False,
    full: bool = False,
    *,
    db: ThreatDB | None = None,
    vt_provider: BaseProvider | None = None,
    urlscan_provider: BaseProvider | None = None,
    cf_provider: BaseProvider | None = None,
    rdap_provider: BaseProvider | None = None,
    deepseek_key: str | None = None,
) -> dict[str, Any]:
    """执行一次检测并返回 CLI 输出结构（provider 可注入以便测试）。

    注入的 provider 由调用方管理生命周期（测试用 FakeProvider）；
    未注入的由本函数按 BYO Key 优先级真实构建并在结束时关闭。
    返回：{"ok": true, "mode": {...}, "report": {...}} 或
          {"ok": false, "error": {"code", "message"}}（输入校验失败等）。
    """
    own_db = db is None
    if own_db:
        db = ThreatDB(settings.threat_db_path)
    store = ConfigStore(settings.threat_db_path)
    # 本次新建、需要函数结束时关闭的 Provider
    built: list[BaseProvider] = []
    try:
        if vt_provider is None or urlscan_provider is None:
            new_vt, new_us, new_cf, new_rdap, mode = _build_providers(db, store)
            built = [p for p in (new_vt, new_us, new_cf, new_rdap)
                     if p is not None]
            vt_provider = vt_provider if vt_provider is not None else new_vt
            urlscan_provider = urlscan_provider if urlscan_provider is not None else new_us
            cf_provider = cf_provider if cf_provider is not None else new_cf
            rdap_provider = rdap_provider if rdap_provider is not None else new_rdap
            # 真实路径：mode 反映密钥配置状态（未配密钥的源会走 not_configured 降级）
        else:
            # 测试注入路径：mode 反映参与检测的源
            mode = {
                "virustotal": vt_provider is not None,
                "urlscan": urlscan_provider is not None,
                "deepseek": bool(deepseek_key),
                "engine_version": __version__,
            }

        from copy import deepcopy

        effective = deepcopy(settings)
        if deepseek_key is not None:
            effective.deepseek_api_key = deepseek_key

        try:
            report = await analyze(
                raw_input=raw_input,
                input_type="url",
                db=db,
                vt_provider=vt_provider,
                settings=effective,
                cf_provider=cf_provider,
                rdap_provider=rdap_provider,
                urlscan_provider=urlscan_provider,
                deep_scan=deep_scan,
            )
        finally:
            for p in built:
                aclose = getattr(p, "aclose", None)
                if aclose is not None:
                    try:
                        await aclose()
                    except Exception:  # noqa: BLE001（清理失败不影响结果）
                        pass
        return {
            "ok": True,
            "mode": mode,
            "report": report.model_dump() if full else _compact_report(report),
        }
    except UrlValidationError as exc:
        return {"ok": False, "error": {"code": exc.code, "message": exc.message}}
    finally:
        store.close()
        if own_db:
            db.close()  # type: ignore[union-attr]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="可疑链接风险分析智能体 CLI（输出 JSON）",
    )
    parser.add_argument("url", help="待检测的链接（http/https 或裸域名）")
    parser.add_argument("--deep", action="store_true",
                        help="深度检测：跳过智能体预算权衡，查询全部可用权威源")
    parser.add_argument("--full", action="store_true",
                        help="输出完整报告 JSON（默认为紧凑视图）")
    args = parser.parse_args(argv)

    result = asyncio.run(run_check(args.url, deep_scan=args.deep, full=args.full))
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
