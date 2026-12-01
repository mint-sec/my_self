"""认证服务：注册、登录、会话（JWT Cookie）。

- JWT：HS256 手写（app.crypto），httpOnly Cookie 为主 + Authorization Bearer 兼容；
- 密码：PBKDF2-HMAC-SHA256 600k 迭代（标准库）；
- 注册开放，防灌水靠每 IP 每日限额（rate_limit 调 user_store 计数）；
- 登录失败 5 次锁 15 分钟（SQLite 持久化）；
- 管理员账号由环境变量首启注入（ADMIN_USERNAME/ADMIN_PASSWORD）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.config import Settings
from app.crypto import jwt_sign, jwt_verify
from app.user_store import User, UserStore

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,30}$")
COOKIE_NAME = "linkguard_token"

# 注册响应的引导信息（BYO Key 分层价值说明 + 免费获取教程）
# steps 为逐条可执行步骤；前端「密钥设置」弹窗内置同款教程（保持文案同步）
KEY_GUIDE = {
    "VIRUSTOTAL_API_KEY": {
        "label": "VirusTotal API 密钥",
        "steps": [
            "打开 virustotal.com，点右上角 Sign up 注册（免费，支持 Google 账号一键注册）",
            "登录后点右上角头像 → API key（或直接访问下方链接）",
            "页面上「API key」一栏即你的密钥（64 位小写十六进制），点击复制",
            "回到本服务「密钥设置」粘贴保存，立即生效",
        ],
        "url": "https://www.virustotal.com/gui/my-apikey",
        "quota_note": "免费档 4 次/分钟、500 次/天；用于 URL 级多引擎信誉查询",
        "required_for": "外部权威复核（体验额度也提供，用完可自配）",
    },
    "URLSCAN_API_KEY": {
        "label": "urlscan.io API 密钥",
        "steps": [
            "打开 urlscan.io，点右上角 Sign up 注册（邮箱即可，免费）",
            "登录后点右上角头像 → API Keys（或直接访问下方链接）",
            "点击「Create / Generate API Key」，得到 UUID 格式密钥（形如 5af1xxxx-xxxx-…）",
            "复制保存，回到本服务「密钥设置」粘贴",
        ],
        "url": "https://urlscan.io/user/profile/",
        "quota_note": "免费档可提交扫描查询（有频率限制）；页面级证据（截图/落地页）",
        "required_for": "页面级证据与钓鱼页截图",
    },
    "DEEPSEEK_API_KEY": {
        "label": "DeepSeek API 密钥",
        "steps": [
            "打开 platform.deepseek.com，注册账号（邮箱或手机号）",
            "登录后进入左侧「API Keys」页面（或直接访问下方链接）",
            "点「创建 API key」，任意命名（如 linkguard），复制生成的 sk- 开头密钥",
            "注意：密钥只在创建时完整显示一次，务必当场保存；忘了只能删除重建",
            "回到本服务「密钥设置」粘贴保存（选填，不配则用内置模板解读）",
        ],
        "url": "https://platform.deepseek.com/api_keys",
        "quota_note": "按量计费（本项目单次检测最多几次调用、token 极少，少量余额可用很久）；选填",
        "required_for": "AI 通俗解读与智能体决策（不配则用内置模板）",
    },
}


@dataclass
class AuthResult:
    ok: bool
    error_code: str = ""
    message: str = ""
    user: User | None = None
    token: str = ""


class AuthService:
    def __init__(self, settings: Settings, store: UserStore) -> None:
        self._s = settings
        self._store = store

    # ---------------- 注册 ----------------

    def validate_credentials(self, username: str, password: str) -> str | None:
        if not USERNAME_PATTERN.match(username or ""):
            return ("用户名需 3~30 位字母/数字/下划线/横线")
        if len(password or "") < 8:
            return "密码至少 8 位"
        if len(password) > 128:
            return "密码过长（≤128）"
        return None

    def register(self, username: str, password: str, ip: str) -> AuthResult:
        err = self.validate_credentials(username, password)
        if err:
            return AuthResult(False, "invalid_input", err)
        if self._store.username_exists(username):
            return AuthResult(False, "username_taken", "用户名已被占用")
        if (self._store.registration_count_today(ip)
                >= self._s.rl_registrations_per_ip_daily):
            return AuthResult(
                False, "reg_rate_limited",
                f"该 IP 今日注册数已达上限（{self._s.rl_registrations_per_ip_daily} 个/天）",
            )
        from app.crypto import hash_password

        user_id = self._store.create_user(username, hash_password(password))
        self._store.record_registration(ip)
        user = self._store.get_user(user_id)
        token = self.issue_token(user)
        return AuthResult(True, user=user, token=token)

    # ---------------- 登录 ----------------

    def login(self, username: str, password: str) -> AuthResult:
        user = self._store.get_user_by_username(username or "")
        if user is None:
            # 统一模糊错误信息（不暴露"用户不存在"）
            return AuthResult(False, "bad_credentials", "用户名或密码不正确")
        if user.is_disabled:
            return AuthResult(False, "account_disabled", "账号已被禁用，请联系管理员")
        if self._store.login_locked(user.id):
            return AuthResult(
                False, "account_locked",
                "登录失败次数过多，账号已临时锁定（15 分钟后自动解锁）",
            )
        from app.crypto import verify_password

        stored = self._store.get_password_hash(user.id)
        if not stored or not verify_password(password or "", stored):
            self._store.record_login_failure(user.id)
            return AuthResult(False, "bad_credentials", "用户名或密码不正确")
        self._store.record_login_success(user.id)
        token = self.issue_token(user)
        return AuthResult(True, user=user, token=token)

    # ---------------- 会话 ----------------

    def issue_token(self, user: User) -> str:
        return jwt_sign(
            {"sub": user.id, "username": user.username, "admin": user.is_admin},
            self._s.jwt_secret,
            int(self._s.jwt_expire_hours * 3600),
        )

    def resolve_user(self, token: str | None) -> User | None:
        """从 JWT 解析当前用户；无效/过期/禁用一律返回 None。"""
        if not token:
            return None
        payload = jwt_verify(token, self._s.jwt_secret)
        if not payload:
            return None
        try:
            user = self._store.get_user(int(payload.get("sub", 0)))
        except (TypeError, ValueError):
            return None
        if user is None or user.is_disabled:
            return None
        return user

    # ---------------- 首启注入管理员 ----------------

    def ensure_admin(self) -> bool:
        """按环境变量注入管理员账号；已存在则跳过。返回是否新建。"""
        u, p = self._s.admin_username, self._s.admin_password
        if not u or not p:
            return False
        if self._store.username_exists(u):
            return False
        from app.crypto import hash_password

        self._store.create_user(u, hash_password(p), is_admin=True)
        return True
