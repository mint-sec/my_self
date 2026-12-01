"""用户存储测试：账号、加密 key、登录锁定、日用量、注册防灌水。"""

from __future__ import annotations

import sqlite3

import pytest

from app.crypto import fernet_from_master, generate_master_key, hash_password
from app.user_store import UserStore


@pytest.fixture()
def store(tmp_path) -> UserStore:
    return UserStore(str(tmp_path / "users.db"), fernet_from_master(generate_master_key()))


class TestUsers:
    def test_create_and_get(self, store):
        uid = store.create_user("alice", hash_password("password-1"))
        user = store.get_user(uid)
        assert user.username == "alice"
        assert user.is_admin is False
        assert user.is_disabled is False

    def test_duplicate_username(self, store):
        store.create_user("bob", hash_password("password-1"))
        with pytest.raises(sqlite3.IntegrityError):
            store.create_user("bob", hash_password("password-2"))

    def test_get_by_username(self, store):
        uid = store.create_user("carol", hash_password("password-1"))
        assert store.get_user_by_username("carol").id == uid
        assert store.get_user_by_username("nobody") is None
        assert store.username_exists("carol") is True

    def test_public_payload_has_no_secrets(self, store):
        uid = store.create_user("dave", hash_password("password-1"))
        pub = store.get_user(uid).as_public()
        assert "password" not in pub
        assert pub["username"] == "dave"


class TestUserKeys:
    def test_roundtrip_encrypted(self, store):
        uid = store.create_user("eve", hash_password("password-1"))
        store.set_user_key(uid, "VIRUSTOTAL_API_KEY", "vt-secret-123456")
        keys = store.get_user_keys(uid)
        assert keys["VIRUSTOTAL_API_KEY"] == "vt-secret-123456"

    def test_stored_value_is_ciphertext(self, store, tmp_path):
        uid = store.create_user("frank", hash_password("password-1"))
        store.set_user_key(uid, "VIRUSTOTAL_API_KEY", "vt-secret-123456")
        # 直接读库验证：落库的不是明文
        conn = sqlite3.connect(str(tmp_path / "users.db"))
        row = conn.execute(
            "SELECT encrypted_value FROM user_keys WHERE user_id = ?", (uid,)
        ).fetchone()
        conn.close()
        assert "vt-secret-123456" not in row[0]

    def test_invalid_key_name_rejected(self, store):
        uid = store.create_user("gina", hash_password("password-1"))
        with pytest.raises(ValueError):
            store.set_user_key(uid, "RANDOM_KEY", "x" * 20)

    def test_clear(self, store):
        uid = store.create_user("hank", hash_password("password-1"))
        store.set_user_key(uid, "DEEPSEEK_API_KEY", "ds-key-abcdefg12345")
        assert store.clear_user_key(uid, "DEEPSEEK_API_KEY") is True
        assert "DEEPSEEK_API_KEY" not in store.get_user_keys(uid)
        assert store.clear_user_key(uid, "DEEPSEEK_API_KEY") is False

    def test_status_masked_only(self, store):
        uid = store.create_user("iris", hash_password("password-1"))
        secret = "vt-secret-abcdefghij"
        store.set_user_key(uid, "VIRUSTOTAL_API_KEY", secret)
        statuses = store.user_key_status(uid)
        vt = next(s for s in statuses if s["name"] == "VIRUSTOTAL_API_KEY")
        assert vt["configured"] is True
        assert secret not in (vt["masked_preview"] or "")
        assert "****" in vt["masked_preview"]
        ds = next(s for s in statuses if s["name"] == "DEEPSEEK_API_KEY")
        assert ds["configured"] is False

    def test_wrong_master_key_yields_no_keys(self, tmp_path):
        # MASTER_KEY 变更后：旧密文不可读 → 视为未配置（不崩溃）
        path = str(tmp_path / "u.db")
        s1 = UserStore(path, fernet_from_master(generate_master_key()))
        uid = s1.create_user("jack", hash_password("password-1"))
        s1.set_user_key(uid, "VIRUSTOTAL_API_KEY", "vt-secret-123456")
        s1.close()
        s2 = UserStore(path, fernet_from_master(generate_master_key()))
        assert s2.get_user_keys(uid) == {}
        assert all(not k["configured"] for k in s2.user_key_status(uid))
        s2.close()


class TestLoginLockout:
    def test_lock_after_5_failures(self, store):
        uid = store.create_user("kate", hash_password("password-1"))
        for _ in range(5):
            store.record_login_failure(uid)
        assert store.login_locked(uid) is True

    def test_success_resets(self, store):
        uid = store.create_user("liam", hash_password("password-1"))
        for _ in range(4):
            store.record_login_failure(uid)
        assert store.login_locked(uid) is False  # 4 次未锁
        store.record_login_success(uid)
        assert store.get_password_hash(uid)  # 可正常登录
        store.record_login_failure(uid)  # 重新计数
        assert store.login_locked(uid) is False  # 只失败 1 次不锁


class TestDailyUsage:
    def test_add_and_get(self, store):
        uid = store.create_user("mona", hash_password("password-1"))
        assert store.get_daily_usage(uid) == {"external_points": 0, "ai_points": 0}
        store.add_daily_usage(uid, external=2, ai=1)
        store.add_daily_usage(uid, external=1, ai=3)
        usage = store.get_daily_usage(uid)
        assert usage["external_points"] == 3
        assert usage["ai_points"] == 4

    def test_per_day_isolation(self, store):
        uid = store.create_user("nora", hash_password("password-1"))
        store.add_daily_usage(uid, external=5)
        # 指定昨天的日期读：应为 0（日计数按 day 隔离）
        assert store.get_daily_usage(uid, day="2000-01-01")["external_points"] == 0


class TestRegistrationLimit:
    def test_count_and_record(self, store):
        assert store.registration_count_today("1.2.3.4") == 0
        for _ in range(5):
            store.record_registration("1.2.3.4")
        assert store.registration_count_today("1.2.3.4") == 5
        assert store.registration_count_today("5.6.7.8") == 0  # IP 隔离
