"""管理后台 API（V6）：仅 is_admin 用户可访问。

端点：
- GET  /api/admin/overview              今日全站汇总 + 用户统计 + 平台 key 状态
- GET  /api/admin/users                 用户列表（状态/BYO/今日与累计用量）
- POST /api/admin/users/{id}/disable    禁用账号（不能禁用自己）
- POST /api/admin/users/{id}/enable     启用账号
- POST /api/admin/users/{id}/unlock     清除登录锁定
- GET  /api/admin/usage/daily?days=14   近 N 天按日聚合用量
- GET  /api/admin/detections?limit=50   最近全局检测 + 今日结论分布
- GET  /api/admin/registrations?days=7  近 N 天注册来源（防灌水可见性）

红线：
- 用户密钥只回显配置数量/掩码，绝不回显完整密钥；
- 不提供删除用户与改密接口（低风险原则；禁用即时生效）；
- 认证未启用时一律 404（不暴露管理面存在）。
"""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse

from app import deps
from app.config import settings
from app.user_store import User

from fastapi import APIRouter

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _admin(request: Request) -> tuple[User | None, JSONResponse | None]:
    """管理员守卫：返回 (用户, None) 或 (None, 错误响应)。"""
    if not deps.auth_enabled(request):
        # 本地模式无管理员概念：404 不暴露管理面存在
        return None, JSONResponse(status_code=404, content={"error": {
            "code": "not_found", "message": "接口不存在",
        }})
    user = deps.current_user(request)
    if user is None:
        return None, JSONResponse(status_code=401, content={"error": {
            "code": "auth_required", "message": "请先登录",
        }})
    if not user.is_admin:
        return None, JSONResponse(status_code=403, content={"error": {
            "code": "admin_required", "message": "需要管理员权限",
        }})
    return user, None


@router.get("/overview")
async def overview(request: Request) -> JSONResponse:
    admin, err = _admin(request)
    if err:
        return err
    store = request.app.state.user_store
    db = request.app.state.db

    users = store.list_users_admin()          # 含今日用量（UTC 日）
    today_ext = sum(u["today_external"] for u in users)
    today_ai = sum(u["today_ai"] for u in users)
    active_today = sum(1 for u in users if u["today_external"] or u["today_ai"])
    byo_users = sum(1 for u in users if u["key_count"] > 0)
    stats = store.count_users()

    return JSONResponse(content={
        "ok": True,
        "admin": admin.username,
        "today": {
            "detections": db.detections_count_since(1.0),
            "external_points": today_ext,
            "ai_points": today_ai,
            "active_users": active_today,
        },
        "users": stats,
        "byo_users": byo_users,
        "platform_keys": {
            "virustotal_configured": bool(settings.virustotal_api_key),
            "deepseek_configured": bool(settings.deepseek_api_key),
            "urlscan_configured": bool(settings.urlscan_api_key),
        },
        "quota_limits": {
            "external_daily": settings.quota_external_daily,
            "ai_daily": settings.quota_ai_daily,
        },
    })


@router.get("/users")
async def list_users(request: Request) -> JSONResponse:
    _, err = _admin(request)
    if err:
        return err
    store = request.app.state.user_store
    return JSONResponse(content={
        "ok": True,
        "users": store.list_users_admin(),
    })


def _user_action(request: Request, user_id: int, action: str) -> JSONResponse:
    admin, err = _admin(request)
    if err:
        return err
    store = request.app.state.user_store

    target = store.get_user(user_id)
    if target is None:
        return JSONResponse(status_code=404, content={"error": {
            "code": "user_not_found", "message": "用户不存在",
        }})

    if action == "disable":
        if target.id == admin.id:
            return JSONResponse(status_code=400, content={"error": {
                "code": "self_disable", "message": "不能禁用当前登录的管理员自己",
            }})
        store.set_user_disabled(user_id, True)
        return JSONResponse(content={"ok": True, "message": f"已禁用 {target.username}"})
    if action == "enable":
        store.set_user_disabled(user_id, False)
        return JSONResponse(content={"ok": True, "message": f"已启用 {target.username}"})
    if action == "unlock":
        store.unlock_user(user_id)
        return JSONResponse(content={"ok": True, "message": f"已清除 {target.username} 的登录锁定"})
    return JSONResponse(status_code=400, content={"error": {
        "code": "unknown_action", "message": "未知操作",
    }})


@router.post("/users/{user_id}/disable")
async def disable_user(user_id: int, request: Request) -> JSONResponse:
    return _user_action(request, user_id, "disable")


@router.post("/users/{user_id}/enable")
async def enable_user(user_id: int, request: Request) -> JSONResponse:
    return _user_action(request, user_id, "enable")


@router.post("/users/{user_id}/unlock")
async def unlock_user(user_id: int, request: Request) -> JSONResponse:
    return _user_action(request, user_id, "unlock")


@router.get("/usage/daily")
async def usage_daily(request: Request, days: int = 14) -> JSONResponse:
    _, err = _admin(request)
    if err:
        return err
    store = request.app.state.user_store
    return JSONResponse(content={
        "ok": True,
        "days": max(1, min(days, 90)),
        "series": store.usage_by_day(days),
    })


@router.get("/detections")
async def detections(request: Request, limit: int = 50) -> JSONResponse:
    _, err = _admin(request)
    if err:
        return err
    db = request.app.state.db
    return JSONResponse(content={
        "ok": True,
        "recent": db.recent_detections(limit),
        "today_distribution": db.verdict_distribution(1.0),
        "week_distribution": db.verdict_distribution(7.0),
    })


@router.get("/registrations")
async def registrations(request: Request, days: int = 7) -> JSONResponse:
    _, err = _admin(request)
    if err:
        return err
    store = request.app.state.user_store
    return JSONResponse(content={
        "ok": True,
        "days": max(1, min(days, 90)),
        "rows": store.registration_stats(days),
    })
