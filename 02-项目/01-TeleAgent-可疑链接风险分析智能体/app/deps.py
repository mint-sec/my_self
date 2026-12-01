"""共享请求依赖：认证辅助（V6 从 main.py 抽出，供主路由与管理后台复用）。

红线不变：token 只从 Cookie / Bearer 读取，日志永不记录。
"""

from __future__ import annotations

from fastapi import Request

from app.auth import COOKIE_NAME
from app.user_store import User


def auth_enabled(request: Request) -> bool:
    """运行时判定（测试可通过 app.state.auth 注入/移除组件切换模式）。"""
    return getattr(request.app.state, "auth", None) is not None


def token_from(request: Request) -> str | None:
    """Cookie 优先，Authorization Bearer 兼容（API 调试）。"""
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def current_user(request: Request) -> User | None:
    """解析当前登录用户；未开启认证/未登录返回 None。"""
    if not auth_enabled(request):
        return None
    token = token_from(request)
    if not token:
        return None
    return request.app.state.auth.resolve_user(token)


def client_ip(request: Request) -> str:
    """客户端 IP（反代场景取 X-Forwarded-For 首段，nginx 已配置透传）。"""
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
