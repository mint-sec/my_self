"""认证服务测试：注册/登录/会话/锁定/管理员注入。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.auth import AuthService
from app.config import Settings
from app.crypto import fernet_from_master, generate_master_key, hash_password
from app.user_store import UserStore


@pytest.fixture()
def auth(tmp_path) -> AuthService:
    settings = Settings()
    settings.master_key = generate_master_key()
    settings.jwt_secret = "unit-test-jwt-secret-0123456789abcdef"
    settings.jwt_expire_hours = 1.0
    settings.rl_registrations_per_ip_daily = 2
    settings.admin_username = ""
    settings.admin_password = ""
    store = UserStore(str(tmp_path / "auth.db"), fernet_from_master(settings.master_key))
    return AuthService(settings, store)


class TestRegister:
    def test_success(self, auth):
        r = auth.register("alice", "password-1", "1.1.1.1")
        assert r.ok and r.user.username == "alice" and r.token
        assert auth.resolve_user(r.token).username == "alice"

    def test_username_validation(self, auth):
        assert not auth.register("ab", "password-1", "1.1.1.1").ok       # 太短
        assert not auth.register("a" * 31, "password-1", "1.1.1.1").ok   # 太长
        assert not auth.register("中文用户名", "password-1", "1.1.1.1").ok  # 非法字符
        assert not auth.register("ok-name", "short", "1.1.1.1").ok       # 密码短

    def test_duplicate(self, auth):
        auth.register("bob", "password-1", "1.1.1.1")
        r = auth.register("bob", "password-2", "1.1.1.1")
        assert not r.ok and r.error_code == "username_taken"

    def test_ip_rate_limit(self, auth):
        # 每日 2 个/IP
        assert auth.register("usr1", "password-1", "9.9.9.9").ok
        assert auth.register("usr2", "password-1", "9.9.9.9").ok
        r = auth.register("usr3", "password-1", "9.9.9.9")
        assert not r.ok and r.error_code == "reg_rate_limited"
        # 其他 IP 不受限
        assert auth.register("usr4", "password-1", "8.8.8.8").ok


class TestLogin:
    def test_success(self, auth):
        auth.register("carol", "password-1", "1.1.1.1")
        r = auth.login("carol", "password-1")
        assert r.ok and r.token
        assert auth.resolve_user(r.token).username == "carol"

    def test_unknown_user_fuzzy_error(self, auth):
        r = auth.login("ghost", "password-1")
        assert not r.ok and r.error_code == "bad_credentials"
        assert "不存在" not in r.message  # 不暴露用户是否存在

    def test_wrong_password(self, auth):
        auth.register("dave", "password-1", "1.1.1.1")
        r = auth.login("dave", "wrong-pass-1")
        assert not r.ok and r.error_code == "bad_credentials"

    def test_lockout_after_5_failures(self, auth):
        auth.register("erin", "password-1", "1.1.1.1")
        for i in range(5):
            assert not auth.login("erin", f"wrong-{i}").ok
        locked = auth.login("erin", "password-1")  # 正确密码也被锁
        assert not locked.ok and locked.error_code == "account_locked"
        assert "15 分钟" in locked.message

    def test_success_between_failures_resets(self, auth):
        auth.register("finn", "password-1", "1.1.1.1")
        for _ in range(4):
            auth.login("finn", "wrong-pass")
        assert auth.login("finn", "password-1").ok  # 第 5 次正确 → 重置
        for _ in range(4):
            auth.login("finn", "wrong-pass")
        assert auth.login("finn", "password-1").ok  # 又重置


class TestSession:
    def test_resolve_invalid_token(self, auth):
        assert auth.resolve_user(None) is None
        assert auth.resolve_user("") is None
        assert auth.resolve_user("garbage.token") is None

    def test_token_of_other_secret_invalid(self, auth):
        from app.crypto import jwt_sign

        token = jwt_sign({"sub": 1}, "totally-other-secret-012345", 60)
        assert auth.resolve_user(token) is None

    def test_disabled_user_rejected(self, auth):
        r = auth.register("gina", "password-1", "1.1.1.1")
        # 直接改库禁用
        auth._store._conn.execute("UPDATE users SET is_disabled = 1 WHERE id = ?", (r.user.id,))
        auth._store._conn.commit()
        assert auth.resolve_user(r.token) is None


class TestAdmin:
    def test_admin_bootstrap(self, tmp_path):
        settings = Settings()
        settings.master_key = generate_master_key()
        settings.jwt_secret = "unit-test-jwt-secret-0123456789abcdef"
        settings.admin_username = "rootadmin"
        settings.admin_password = "admin-password-1"
        store = UserStore(str(tmp_path / "a.db"), fernet_from_master(settings.master_key))
        svc = AuthService(settings, store)
        assert svc.ensure_admin() is True
        assert svc.ensure_admin() is False  # 已存在不再建
        r = svc.login("rootadmin", "admin-password-1")
        assert r.ok and r.user.is_admin

    def test_no_admin_when_env_empty(self, tmp_path):
        settings = Settings()
        settings.master_key = generate_master_key()
        settings.jwt_secret = "unit-test-jwt-secret-0123456789abcdef"
        settings.admin_username = ""
        settings.admin_password = ""
        store = UserStore(str(tmp_path / "b.db"), fernet_from_master(settings.master_key))
        assert AuthService(settings, store).ensure_admin() is False
