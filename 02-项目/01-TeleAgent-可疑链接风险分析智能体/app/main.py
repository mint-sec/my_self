"""FastAPI 应用入口。

路由：
- GET  /                前端页面（frontend/index.html）
- POST /api/analyze     提交链接 → 统一风险报告（AUTH_ENABLED=1 时需登录 + 限额）
- GET  /api/health      服务与配置状态（不含任何密钥内容）
- GET  /api/examples    演示用示例链接（正常/仿冒/已知恶意）
- GET  /api/settings    密钥配置状态（只读回显：布尔 + 掩码，永不回显密钥）
- POST /api/settings    保存密钥（本地模式全局热重载 / 认证模式存当前用户）
- DELETE /api/settings  清除密钥

认证模式（AUTH_ENABLED=1，V5 公网部署）新增：
- POST /api/auth/register  开放注册（每 IP 5 个/天；新用户进入体验模式）
- POST /api/auth/login     登录（失败 5 次锁 15 分钟；JWT httpOnly Cookie）
- POST /api/auth/logout    退出
- GET  /api/auth/me        当前用户 + 配额总览 + 密钥配置状态 + 注册引导

体验模式：用户未配 BYO Key 时使用平台 key（服务器 .env），外查/AI 消耗
体验桶（滑窗恢复 + 日封顶，见 rate_limit.py）；BYO 用户不扣桶。
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from copy import deepcopy

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import __version__, seed as seed_module
from app.admin import router as admin_router
from app.config import ROOT_DIR, settings
from app.config_store import CONFIGURABLE_KEYS, ConfigStore
from app.auth import COOKIE_NAME, KEY_GUIDE, AuthService
from app.crypto import CryptoError, fernet_from_master
from app.deps import (
    auth_enabled as _auth_enabled,
    client_ip as _client_ip,
    current_user as _current_user,
    token_from as _token_from,
)
from app.provider_pool import ProviderPool
from app.rate_limit import QuotaService
from app.user_store import User, UserStore
from app.providers.cloudflare_dns import CloudflareDNSProvider
from app.providers.rdap import RdapProvider
from app.providers.urlscan import UrlscanProvider
from app.providers.virustotal import VirusTotalProvider
from app.schemas import AnalyzeRequest, Report
from app.threat_db import ThreatDB
from app.url_utils import UrlValidationError, normalize_url
from app.workflow import analyze

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@dataclass
class RuntimeConfig:
    """运行时配置快照：BYO Key 覆盖 .env 后的生效值（每请求读取）。"""

    vt_key: str
    ds_key: str
    us_key: str

    @property
    def vt_configured(self) -> bool:
        return bool(self.vt_key)

    @property
    def ds_configured(self) -> bool:
        return bool(self.ds_key)

    @property
    def urlscan_configured(self) -> bool:
        return bool(self.us_key)


def _runtime_config(store: ConfigStore) -> RuntimeConfig:
    vt = store.get("VIRUSTOTAL_API_KEY") or settings.virustotal_api_key
    ds = store.get("DEEPSEEK_API_KEY") or settings.deepseek_api_key
    us = store.get("URLSCAN_API_KEY") or settings.urlscan_api_key
    return RuntimeConfig(vt_key=vt.strip(), ds_key=ds.strip(), us_key=us.strip())


def _auth_enabled(request: Request) -> bool:
    """运行时判定（测试可通过 app.state.auth 注入/移除组件切换模式）。"""
    return getattr(request.app.state, "auth", None) is not None


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 初始化威胁库（必要时自动播种：优先在线 OpenPhish，失败用离线样本）
    db = ThreatDB(settings.threat_db_path)
    if settings.auto_seed and db.count() == 0:
        result = seed_module.seed_threat_db(db, try_online=True)
        logger.info("威胁库自动播种: %s", result)
    app.state.db = db

    # BYO Key 存储（与威胁库共库的 app_config 表；本地演示场景）
    store = ConfigStore(settings.threat_db_path)
    app.state.store = store

    rc = _runtime_config(store)
    app.state.vt = VirusTotalProvider(
        api_key=rc.vt_key,
        base_url=settings.virustotal_base_url,
        timeout=settings.request_timeout_seconds,
        db=db,
        min_interval_seconds=settings.vt_min_interval_seconds,
        cache_ttl_hours=settings.vt_cache_ttl_hours,
        no_record_ttl_hours=settings.no_record_cache_ttl_minutes / 60.0,
    )
    # Tier 3b：urlscan 页面级证据源（GET-only）
    app.state.urlscan = UrlscanProvider(
        api_key=rc.us_key,
        base_url=settings.urlscan_base_url,
        timeout=settings.request_timeout_seconds,
        db=db,
        cache_ttl_hours=settings.urlscan_cache_ttl_hours,
        no_record_ttl_hours=settings.no_record_cache_ttl_minutes / 60.0,
    )
    # Tier 2 被动信号层（免费、无密钥、不接触目标服务器）
    app.state.cf = CloudflareDNSProvider(timeout=6.0)
    app.state.rdap = RdapProvider(timeout=6.0)

    # ---- 认证模式组件（V5；AUTH_ENABLED=0 时置 None，保持本地体验） ----
    app.state.auth = None
    app.state.user_store = None
    app.state.quota = None
    app.state.pool = None
    if settings.auth_enabled:
        if not settings.master_key:
            raise RuntimeError(
                "AUTH_ENABLED=1 但 MASTER_KEY 未配置（生成："
                "python -c \"from app.crypto import generate_master_key as g; print(g())\"）"
            )
        if not settings.jwt_secret or len(settings.jwt_secret) < 16:
            raise RuntimeError("AUTH_ENABLED=1 但 JWT_SECRET 未配置或过短（≥16 字符）")
        try:
            fernet = fernet_from_master(settings.master_key)
        except CryptoError as exc:
            raise RuntimeError(f"AUTH_ENABLED=1 但 MASTER_KEY 无效：{exc}") from exc
        user_store = UserStore(settings.auth_db_path, fernet)
        auth = AuthService(settings, user_store)
        if auth.ensure_admin():
            logger.info("已按环境变量创建管理员账号: %s", settings.admin_username)
        app.state.user_store = user_store
        app.state.auth = auth
        app.state.quota = QuotaService(settings, user_store)
        app.state.pool = ProviderPool(settings, db, user_store)

    yield
    if app.state.pool is not None:
        await app.state.pool.aclose_all()
    if app.state.user_store is not None:
        app.state.user_store.close()
    await app.state.vt.aclose()
    await app.state.urlscan.aclose()
    await app.state.cf.aclose()
    await app.state.rdap.aclose()
    db.close()
    store.close()


app = FastAPI(
    title="可疑链接风险分析智能体",
    version=__version__,
    description="面向普通用户的链接风险检测与解释服务（比赛 MVP）",
    lifespan=lifespan,
)

# 管理后台 API（V6：内部强校验 is_admin，认证未启用时 404）
app.include_router(admin_router)

# 前端静态资源（页面与本地化的 jsQR 解码库）
app.mount("/frontend", StaticFiles(directory=ROOT_DIR / "frontend"), name="frontend")


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(ROOT_DIR / "frontend" / "index.html", media_type="text/html")


@app.get("/admin", include_in_schema=False)
async def admin_page() -> FileResponse:
    """管理后台页面（页面本身无权限校验，数据接口逐请求校验 is_admin）。"""
    return FileResponse(ROOT_DIR / "frontend" / "admin.html", media_type="text/html")


@app.get("/robots.txt", include_in_schema=False)
async def robots() -> PlainTextResponse:
    """全站对搜索引擎 Disallow（登录墙服务，收录无价值且放大扫描面）。"""
    return PlainTextResponse(
        "User-agent: *\n"
        "Disallow: /\n"
    )


# ---------------- 认证辅助 ----------------
# （V6 起移至 app/deps.py 供主路由与管理后台共用；此处以别名保持调用点不变）


def _count_external_cost(
    report: Report, *, include_vt: bool = True, include_urlscan: bool = True,
) -> int:
    """从报告统计真实外查次数（体验桶扣费依据）。

    - ok 且非缓存命中 → 实调（消耗平台 key 配额）；
    - no_report → 实调（VT 4/min 限额也消耗）；
    - error → 不扣（外查失败是服务侧问题，不向用户收费）；
    - skipped / not_configured / not_used → 未调用。

    include_vt / include_urlscan：该源是否由**平台**提供。用户自带 key 的源
    不计费——否则"只配一个 key"的用户会因为 mode=byo 而白用另一个平台源
    （V6-4 修复：按源计费，而不是按整体模式计费）。
    """
    billable = set()
    if include_vt:
        billable.add("virustotal")
    if include_urlscan:
        billable.add("urlscan")
    if not billable:
        return 0
    return sum(
        1 for s in report.sources
        if s.name in billable
        and s.status in ("ok", "no_report")
        and not s.cached
    )


def _count_ai_cost(report: Report) -> int:
    """从报告统计 DeepSeek 真实调用次数（agent 决策步 + 解释生成）。"""
    cost = sum(1 for t in report.trace if t.actor == "agent")
    if report.explanation and report.explanation.provider == "deepseek":
        cost += 1
    return cost


@app.post("/api/analyze", response_model=Report, responses={400: {"description": "输入不合法"}})
async def analyze_endpoint(body: AnalyzeRequest, request: Request) -> JSONResponse | Report:
    db: ThreatDB = request.app.state.db
    vt: VirusTotalProvider = request.app.state.vt
    cf: CloudflareDNSProvider = request.app.state.cf
    rdap: RdapProvider = request.app.state.rdap
    urlscan: UrlscanProvider = request.app.state.urlscan
    store: ConfigStore = request.app.state.store
    user = _current_user(request)

    # ---- 登录墙（V5；认证未启用时放行，本地行为不变） ----
    if _auth_enabled(request) and user is None:
        return JSONResponse(
            status_code=401,
            content={"error": {"code": "auth_required", "message": "请先登录或注册后再使用检测"}},
        )

    try:
        # ---- Provider 路由：认证模式按用户 BYO key；本地模式全局热重载 ----
        nu = None  # 认证模式下的规范化 URL（报告缓存键）
        if _auth_enabled(request):
            resolved = request.app.state.pool.resolve(
                user.id, vt, urlscan,
            )
            effective = deepcopy(settings)
            effective.deepseek_api_key = resolved.deepseek_key
            quota = request.app.state.quota

            # 账号级请求限流（普通 6/min、深度 2/min）
            rl = quota.check_analyze_rate(user.id, deep=body.deep_scan)
            if not rl.allowed:
                return JSONResponse(status_code=429, content={"error": {
                    "code": "rate_limited", "message": rl.reason,
                    **{k: v for k, v in rl.as_dict().items() if k != "allowed"},
                }})

            # ---- 报告级缓存（V5-P0.2）：短时间内重复检测同一 URL 直接复用 ----
            # 上次报告——外查、智能体决策、AI 解释全部零消耗（平台真实成本为零，
            # 故不扣任何额度）。缓存键 = (url_id, deep_scan)；TTL 默认 30 分钟。
            try:
                nu = normalize_url(body.input)
            except UrlValidationError:
                nu = None  # 非法输入交给下方 analyze() 统一返回 400
            if nu is not None:
                cached_json = db.report_cache_get(
                    nu.url_id, body.deep_scan,
                    ttl_minutes=settings.report_cache_ttl_minutes,
                )
                if cached_json is not None:
                    try:
                        cached_report = Report.model_validate_json(cached_json)
                    except Exception:
                        cached_report = None
                    if cached_report is not None:
                        # 命中：记录检测历史（域名记忆继续累积），标注缓存说明后直接返回
                        try:
                            db.record_detection(
                                nu.hostname, cached_report.verdict_status, nu.url_id,
                            )
                        except Exception:
                            pass
                        age_note = (
                            f"本次为 {settings.report_cache_ttl_minutes:.0f} 分钟内相同检测的缓存结果"
                            f"（原始检测时间 {cached_report.checked_at}）：未重新查询外部源、"
                            "未消耗任何检测额度"
                        )
                        cached_report.notes = [age_note] + list(cached_report.notes)
                        # 请求频率计数照常（防高频刷接口），但额度零扣减
                        quota.consume_analyze_rate(user.id)
                        if body.deep_scan:
                            quota.consume_deep_rate(user.id)
                        return cached_report

            # 体验桶：只对**平台持有**的资源计费（按源判断，不按整体模式）
            if resolved.uses_platform_external and body.deep_scan:
                v = quota.check_external(user.id, reserve=1)
                if not v.allowed:
                    return JSONResponse(status_code=429, content={"error": {
                        "code": "quota_exhausted", "message": v.reason,
                        **{k: v for k, v in v.as_dict().items() if k != "allowed"},
                    }})
            # AI 桶不足 → 本次禁用 AI（仅当用的是平台 DeepSeek 时才需要）
            if resolved.deepseek_from_platform:
                if not quota.check_ai(user.id, reserve=4).allowed:
                    effective.deepseek_api_key = ""
            vt_provider = resolved.vt
            urlscan_provider = resolved.urlscan
        else:
            # 本地模式：BYO Key 热生效（每次请求读配置快照，覆盖 Provider 密钥）
            rc = _runtime_config(store)
            if rc.vt_key != vt._api_key:  # noqa: SLF001（同包内受控访问）
                await vt.aclose()
                vt._api_key = rc.vt_key  # noqa: SLF001
                vt._client = None  # 强制重建 httpx client（携带新鉴权头）
            if rc.us_key != urlscan._api_key:  # noqa: SLF001
                await urlscan.aclose()
                urlscan._reset_client(rc.us_key)
            effective = deepcopy(settings)
            effective.deepseek_api_key = rc.ds_key
            effective.urlscan_api_key = rc.us_key
            effective.virustotal_api_key = rc.vt_key
            vt_provider = vt
            urlscan_provider = urlscan

        report = await analyze(
            raw_input=body.input,
            input_type=body.input_type,
            db=db,
            vt_provider=vt_provider,
            settings=effective,
            cf_provider=cf,
            rdap_provider=rdap,
            vt_daily_calls=getattr(vt_provider, "calls_today", None),
            urlscan_provider=urlscan_provider,
            urlscan_daily_calls=getattr(urlscan_provider, "calls_today", None),
            deep_scan=body.deep_scan,
        )

        # ---- 事后扣费（按源计费：只有平台提供的源才扣；缓存/失败不扣） ----
        if _auth_enabled(request) and user is not None:
            quota = request.app.state.quota
            quota.consume_analyze_rate(user.id)
            if body.deep_scan:
                quota.consume_deep_rate(user.id)
            quota.consume_external(user.id, _count_external_cost(
                report,
                include_vt=resolved.vt_from_platform,
                include_urlscan=resolved.urlscan_from_platform,
            ))
            if resolved.deepseek_from_platform:
                quota.consume_ai(user.id, _count_ai_cost(report))
            # ---- 写入报告缓存（认证模式；失败报告不缓存，允许立即重试） ----
            if nu is not None and report.verdict_status != "check_failed":
                try:
                    db.report_cache_put(
                        nu.url_id, body.deep_scan, report.model_dump_json(),
                    )
                except Exception:
                    pass

        return report
    except UrlValidationError as exc:
        return JSONResponse(
            status_code=400,
            content={"error": {"code": exc.code, "message": exc.message}},
        )
    except Exception as exc:  # 兜底：不把 500 变成含糊的“安全”
        logger.exception("分析失败")
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": f"服务内部错误：{type(exc).__name__}。本次未产生检测结论，请重试",
                }
            },
        )


@app.get("/api/health")
async def health(request: Request) -> dict:
    db: ThreatDB = request.app.state.db
    store: ConfigStore = request.app.state.store
    rc = _runtime_config(store)
    return {
        "status": "ok",
        "version": __version__,
        "auth_enabled": _auth_enabled(request),
        "virustotal_configured": rc.vt_configured,
        "deepseek_configured": rc.ds_configured,
        "urlscan_configured": rc.urlscan_configured,
        "threat_records": db.count(),
        # 注意：绝不返回密钥本身，只返回是否已配置
    }


@app.get("/api/examples")
async def examples(request: Request) -> dict:
    db: ThreatDB = request.app.state.db
    known_phish = db.example_url() or "http://bc23.primus.rcassocies.com/W_PRIMUS_WINE_PROD/SignIn"
    return {
        "normal": "https://www.baidu.com/",
        "lookalike": "http://paypa1-secure-login.top/verify-account",
        "known_phish": known_phish,
        "note": "normal=常规网站；lookalike=人工构造的仿冒信号示例；known_phish=本地威胁库中的真实钓鱼链接",
    }


# ---------------- BYO Key：设置接口 ----------------


class SettingsUpdateRequest(BaseModel):
    key_name: str = Field(..., pattern="^(VIRUSTOTAL_API_KEY|DEEPSEEK_API_KEY|URLSCAN_API_KEY)$")
    key_value: str = Field(..., min_length=8, max_length=200)


@app.get("/api/settings")
async def get_settings_status(request: Request) -> dict:
    if _auth_enabled(request):
        user = _current_user(request)
        if user is None:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "auth_required", "message": "请先登录"}},
            )
        user_store: UserStore = request.app.state.user_store
        status_list = user_store.user_key_status(user.id)
        return {
            "keys": [
                {
                    "name": s["name"],
                    "label": KEY_GUIDE[s["name"]]["label"],
                    "configured": s["configured"],
                    "masked_preview": s["masked_preview"],
                    "updated_at": s["updated_at"],
                    "source": "user",
                    "hint": KEY_GUIDE[s["name"]]["steps"],
                    "quota_note": KEY_GUIDE[s["name"]]["quota_note"],
                }
                for s in status_list
            ],
            "note": (
                "你的密钥以加密形式存储于服务器数据库（防拖库泄露），前端不保存、"
                "接口永不回显完整密钥；但无法防护服务器管理员读取，请自行评估。"
                "未配置的密钥项由平台体验额度兜底。"
            ),
        }
    store: ConfigStore = request.app.state.store
    vt_status = store.status("VIRUSTOTAL_API_KEY", settings.virustotal_api_key)
    ds_status = store.status("DEEPSEEK_API_KEY", settings.deepseek_api_key)
    us_status = store.status("URLSCAN_API_KEY", settings.urlscan_api_key)
    return {
        "keys": [
            {
                "name": vt_status.name,
                "label": "VirusTotal API 密钥",
                "configured": vt_status.configured,
                "masked_preview": vt_status.masked_preview,
                "updated_at": vt_status.updated_at,
                "source": vt_status.source,
                "hint": "免费注册：virustotal.com → 头像 → API key；配额 4 次/分钟",
            },
            {
                "name": us_status.name,
                "label": "urlscan.io API 密钥",
                "configured": us_status.configured,
                "masked_preview": us_status.masked_preview,
                "updated_at": us_status.updated_at,
                "source": us_status.source,
                "hint": "免费注册：urlscan.io/user/profile/；页面级证据（截图/落地页）",
            },
            {
                "name": ds_status.name,
                "label": "DeepSeek API 密钥",
                "configured": ds_status.configured,
                "masked_preview": ds_status.masked_preview,
                "updated_at": ds_status.updated_at,
                "source": ds_status.source,
                "hint": "选填；注册：platform.deepseek.com；留空则用内置规则模板解释",
            },
        ],
        "note": (
            "密钥仅保存在本机后端数据库，前端不存储、接口不回显完整密钥。"
            "如部署到公网，任何访问者都可能消耗你填写的密钥配额，请自行评估。"
        ),
    }


@app.post("/api/settings")
async def update_settings(body: SettingsUpdateRequest, request: Request) -> dict:
    if _auth_enabled(request):
        user = _current_user(request)
        if user is None:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "auth_required", "message": "请先登录"}},
            )
        if body.key_name not in CONFIGURABLE_KEYS:
            return JSONResponse(
                status_code=400,
                content={"error": {"code": "invalid_key", "message": "不允许配置该键"}},
            )
        user_store: UserStore = request.app.state.user_store
        user_store.set_user_key(user.id, body.key_name, body.key_value)
        logger.info("用户密钥已更新: user=%s key=%s（值不记录）", user.id, body.key_name)
        status = next(
            (k for k in user_store.user_key_status(user.id) if k["name"] == body.key_name),
            None,
        )
        return {
            "ok": True,
            "key": body.key_name,
            "configured": True,
            "masked_preview": status["masked_preview"] if status else None,
            "message": "已加密保存并即时生效（外查将使用你的密钥）",
        }
    store: ConfigStore = request.app.state.store
    if body.key_name not in CONFIGURABLE_KEYS:
        return JSONResponse(
            status_code=400,
            content={"error": {"code": "invalid_key", "message": "不允许配置该键"}},
        )
    store.set(body.key_name, body.key_value.strip())
    logger.info("BYO Key 已更新: %s（值不记录）", body.key_name)
    status = store.status(body.key_name, "")
    return {
        "ok": True,
        "key": body.key_name,
        "configured": True,
        "masked_preview": status.masked_preview,
        "message": "已保存并即时生效（无需重启服务）",
    }


@app.delete("/api/settings/{key_name}")
async def clear_setting(key_name: str, request: Request):
    if _auth_enabled(request):
        user = _current_user(request)
        if user is None:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "auth_required", "message": "请先登录"}},
            )
        if key_name not in CONFIGURABLE_KEYS:
            return JSONResponse(
                status_code=400,
                content={"error": {"code": "invalid_key", "message": "不允许操作该键"}},
            )
        deleted = request.app.state.user_store.clear_user_key(user.id, key_name)
        return {
            "ok": True,
            "key": key_name,
            "cleared": deleted,
            "message": "已清除你的密钥" + ("，外查将回到平台体验额度" if deleted else "（本就未配置）"),
        }
    store: ConfigStore = request.app.state.store
    if key_name not in CONFIGURABLE_KEYS:
        return JSONResponse(
            status_code=400,
            content={"error": {"code": "invalid_key", "message": "不允许操作该键"}},
        )
    deleted = store.clear(key_name)
    return {
        "ok": True,
        "key": key_name,
        "cleared": deleted,
        "message": "已清除自填密钥" + ("，回退 .env 配置" if deleted else "（本就未自填）"),
    }


# ---------------- 认证路由（始终注册；认证未启用时返回 404 语义） ----------------


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=30)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=30)
    password: str = Field(..., min_length=1, max_length=128)


def _auth_cookie(token: str) -> dict:
    """httpOnly Cookie（SameSite=Strict；Secure 由反代 HTTPS 场景保证）。"""
    return {
        "key": COOKIE_NAME,
        "value": token,
        "httponly": True,
        "samesite": "strict",
        "max_age": int(settings.jwt_expire_hours * 3600),
        "path": "/",
    }


@app.post("/api/auth/register")
async def register(body: RegisterRequest, request: Request, response: Response):
    if not _auth_enabled(request):
        return JSONResponse(status_code=404, content={"error": {
            "code": "auth_disabled", "message": "认证功能未启用（本地模式）",
        }})
    result = request.app.state.auth.register(body.username, body.password, _client_ip(request))
    if not result.ok:
        status = 429 if result.error_code == "reg_rate_limited" else 400
        return JSONResponse(status_code=status, content={"error": {
            "code": result.error_code, "message": result.message,
        }})
    response.set_cookie(**_auth_cookie(result.token))
    return {
        "ok": True,
        "user": result.user.as_public(),
        "mode": "trial",  # 新用户默认体验模式
        "message": "注册成功，已进入体验模式（平台提供检测额度，可随时配置自己的密钥）",
        "key_guide": KEY_GUIDE,
    }


@app.post("/api/auth/login")
async def login(body: LoginRequest, request: Request, response: Response):
    if not _auth_enabled(request):
        return JSONResponse(status_code=404, content={"error": {
            "code": "auth_disabled", "message": "认证功能未启用（本地模式）",
        }})
    result = request.app.state.auth.login(body.username, body.password)
    if not result.ok:
        status = 423 if result.error_code == "account_locked" else 401
        return JSONResponse(status_code=status, content={"error": {
            "code": result.error_code, "message": result.message,
        }})
    response.set_cookie(**_auth_cookie(result.token))
    return {"ok": True, "user": result.user.as_public()}


@app.post("/api/auth/logout")
async def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True, "message": "已退出登录"}


@app.get("/api/auth/me")
async def me(request: Request):
    if not _auth_enabled(request):
        return JSONResponse(status_code=404, content={"error": {
            "code": "auth_disabled", "message": "认证功能未启用（本地模式）",
        }})
    user = _current_user(request)
    if user is None:
        return JSONResponse(
            status_code=401,
            content={"error": {"code": "auth_required", "message": "未登录或会话已过期"}},
        )
    user_store: UserStore = request.app.state.user_store
    quota: QuotaService = request.app.state.quota
    keys = user_store.get_user_keys(user.id)
    is_byo = any(keys.values())
    # 部分配置：仍有源走平台 key，会被照常扣额度——必须如实告知，
    # 否则用户以为"填了 key 就免额度"，实际在消耗（V6-4）。
    platform_sources = [
        label for name, label in (
            ("VIRUSTOTAL_API_KEY", "VirusTotal"),
            ("URLSCAN_API_KEY", "urlscan"),
            ("DEEPSEEK_API_KEY", "DeepSeek"),
        ) if not keys.get(name)
    ]
    full_byo = is_byo and not platform_sources
    if full_byo:
        mode_note = "已配置全部密钥：外查与 AI 均使用你自己的 key，不消耗平台额度"
    elif is_byo:
        mode_note = (
            f"已配置部分密钥：{'、'.join(platform_sources)} 仍使用平台 key，"
            "按实际调用扣减体验额度（白名单 / 本地库 / 缓存命中不扣）"
        )
    else:
        mode_note = (
            "体验模式：使用平台密钥与共享额度（随时间恢复，有日上限）；"
            "配置个人密钥后不再消耗平台额度"
        )
    return {
        "ok": True,
        "user": user.as_public(),
        "mode": "byo" if is_byo else "trial",
        "mode_note": mode_note,
        "platform_sources": platform_sources,
        # 只要还有源走平台，就把额度展示出来（部分 BYO 用户同样在被扣）
        "quota": None if full_byo else quota.quota_overview(user.id),
        "keys": user_store.user_key_status(user.id),
        "key_guide": KEY_GUIDE,
        "trust_note": (
            "你的密钥以加密形式存储（防数据库泄露），但无法防护服务器管理员"
            "或进程内存读取；不接受该信任模型的用户请勿在此填写密钥。"
        ),
    }
