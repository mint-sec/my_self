"""管理后台 API 测试（V6）：权限守卫、数据聚合正确性、账号管理操作。

权限矩阵：
- 认证未启用 → 404（不暴露管理面存在）
- 未登录（认证启用）→ 401
- 普通用户 → 403
- 管理员 → 200 + 数据与 SQLite 实际一致
"""

from __future__ import annotations

import importlib
import sys
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

MASTER_KEY = "gZ0FqPnQhXfjZ7LVoLZ5yY9HwM5CZQ3T4jJX2S5dQnA="
JWT_SECRET = "admin-test-jwt-secret-0123456789"


def _reload(monkeypatch, tmp_path, *, auth: str, admin: bool) -> None:
    monkeypatch.setenv("THREAT_DB_PATH", str(tmp_path / "threats.db"))
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "users.db"))
    monkeypatch.setenv("AUTO_SEED", "0")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "")
    monkeypatch.setenv("URLSCAN_API_KEY", "")
    monkeypatch.setenv("AUTH_ENABLED", auth)
    monkeypatch.setenv("MASTER_KEY", MASTER_KEY)
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("JWT_EXPIRE_HOURS", "1")
    if auth == "1" and admin:
        monkeypatch.setenv("ADMIN_USERNAME", "root")
        monkeypatch.setenv("ADMIN_PASSWORD", "AdminPass2026!")
    else:
        monkeypatch.setenv("ADMIN_USERNAME", "")
        monkeypatch.setenv("ADMIN_PASSWORD", "")
    monkeypatch.setenv("RL_REGISTRATIONS_PER_IP_DAILY", "10")

    import app.config as config_mod
    import app.main as main_mod
    importlib.reload(config_mod)
    importlib.reload(main_mod)


@contextmanager
def _auth_client(monkeypatch, tmp_path, *, admin: bool):
    """认证模式客户端（进入 lifespan，app.state 就绪）。"""
    _reload(monkeypatch, tmp_path, auth="1", admin=admin)
    with TestClient(sys.modules["app.main"].app) as c:
        yield c


def _app():
    return sys.modules["app.main"].app


def _login(client: TestClient, username: str, password: str) -> None:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text


def _register_users(client: TestClient, names: list[str]) -> None:
    """用独立客户端注册（注册响应的 Set-Cookie 会覆盖会话，不能污染 admin_client）。"""
    fresh = TestClient(client.app)
    for name in names:
        r = fresh.post("/api/auth/register",
                       json={"username": name, "password": f"{name}Pass2026!"})
        assert r.status_code == 200, r.text


# ---------------- 权限守卫 ----------------


def test_admin_api_404_when_auth_disabled(monkeypatch, tmp_path):
    """认证关闭：管理接口 404，不暴露管理面存在。"""
    _reload(monkeypatch, tmp_path, auth="0", admin=False)
    with TestClient(_app()) as client:
        for path in ("/api/admin/overview", "/api/admin/users"):
            r = client.get(path)
            assert r.status_code == 404


def test_admin_api_401_when_anonymous(monkeypatch, tmp_path):
    with _auth_client(monkeypatch, tmp_path, admin=True) as client:
        r = client.get("/api/admin/overview")
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "auth_required"


def test_admin_api_403_for_regular_user(monkeypatch, tmp_path):
    with _auth_client(monkeypatch, tmp_path, admin=False) as client:
        _register_users(client, ["alice"])
        _login(client, "alice", "alicePass2026!")
        for path, method in (
            ("/api/admin/overview", "get"),
            ("/api/admin/users", "get"),
            ("/api/admin/usage/daily", "get"),
            ("/api/admin/detections", "get"),
            ("/api/admin/registrations", "get"),
            ("/api/admin/users/2/disable", "post"),
        ):
            r = getattr(client, method)(path)
            assert r.status_code == 403, path
            assert r.json()["error"]["code"] == "admin_required"


def test_admin_page_served(monkeypatch, tmp_path):
    """/admin 页面静态可达（权限在数据接口层逐请求校验）。"""
    _reload(monkeypatch, tmp_path, auth="0", admin=False)
    with TestClient(_app()) as client:
        r = client.get("/admin")
        assert r.status_code == 200
        assert "管理后台" in r.text


# ---------------- 管理员数据视图 ----------------


@pytest.fixture()
def admin_client(monkeypatch, tmp_path):
    with _auth_client(monkeypatch, tmp_path, admin=True) as client:
        _login(client, "root", "AdminPass2026!")
        yield client


def test_overview_counts_users_and_usage(admin_client):
    _register_users(admin_client, ["bob", "carol"])
    store = _app().state.user_store
    store.add_daily_usage(2, external=2, ai=1)   # bob = id 2

    r = admin_client.get("/api/admin/overview")
    assert r.status_code == 200
    d = r.json()
    assert d["ok"] is True
    assert d["users"]["total"] == 3              # root + bob + carol
    assert d["users"]["today_new"] == 3          # 全部今天注册
    assert d["today"]["external_points"] == 2
    assert d["today"]["ai_points"] == 1
    assert d["today"]["active_users"] == 1
    assert d["byo_users"] == 0
    assert d["platform_keys"]["virustotal_configured"] is False


def test_overview_marks_byo_users(admin_client):
    _register_users(admin_client, ["dave"])
    store = _app().state.user_store
    store.set_user_key(2, "VIRUSTOTAL_API_KEY", "fake-vt-key")

    assert admin_client.get("/api/admin/overview").json()["byo_users"] == 1
    users = admin_client.get("/api/admin/users").json()["users"]
    dave = next(u for u in users if u["username"] == "dave")
    assert dave["key_count"] == 1


def test_users_list_has_no_sensitive_fields(admin_client):
    _register_users(admin_client, ["erin"])
    users = admin_client.get("/api/admin/users").json()["users"]
    assert users
    for u in users:
        assert "password_hash" not in u
        assert "encrypted_value" not in u


def test_usage_daily_series(admin_client):
    _register_users(admin_client, ["frank"])
    _app().state.user_store.add_daily_usage(2, external=5, ai=3)

    r = admin_client.get("/api/admin/usage/daily?days=14")
    assert r.status_code == 200
    series = r.json()["series"]
    assert series, "今天有消耗，series 不应为空"
    today = series[-1]
    assert today["external_points"] == 5
    assert today["ai_points"] == 3
    assert today["active_users"] == 1


def test_detections_view(admin_client):
    db = _app().state.db
    db.record_detection("evil.example", "malicious_evidence", "u1")
    db.record_detection("ok.example", "no_known_threat_found", "u2")

    r = admin_client.get("/api/admin/detections?limit=10")
    assert r.status_code == 200
    d = r.json()
    assert d["recent"][0]["hostname"] == "ok.example"       # 最新在前
    assert d["today_distribution"]["malicious_evidence"] == 1
    assert d["week_distribution"]["no_known_threat_found"] == 1


def test_registrations_stats(admin_client):
    _register_users(admin_client, ["gina", "hank"])
    r = admin_client.get("/api/admin/registrations?days=7")
    assert r.status_code == 200
    rows = r.json()["rows"]
    row = next(r for r in rows if r["ip"] == "testclient")
    assert row["count"] == 2


# ---------------- 账号管理操作 ----------------


def test_disable_blocks_login_then_enable_restores(admin_client):
    _register_users(admin_client, ["iris"])
    assert admin_client.post("/api/admin/users/2/disable").status_code == 200
    # 禁用后：新登录被拒（独立客户端，同一 app 实例）
    fresh = TestClient(admin_client.app)
    r2 = fresh.post("/api/auth/login",
                    json={"username": "iris", "password": "irisPass2026!"})
    assert r2.status_code == 401
    # 管理员自己会话不受影响
    assert admin_client.get("/api/auth/me").status_code == 200
    # 启用恢复
    assert admin_client.post("/api/admin/users/2/enable").status_code == 200
    r4 = fresh.post("/api/auth/login",
                    json={"username": "iris", "password": "irisPass2026!"})
    assert r4.status_code == 200


def test_cannot_disable_self(admin_client):
    r = admin_client.post("/api/admin/users/1/disable")   # root 自己 id=1
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "self_disable"


def test_unlock_clears_lock(admin_client):
    _register_users(admin_client, ["jack"])
    store = _app().state.user_store
    for _ in range(5):                                     # 触发 5 次失败锁定
        store.record_login_failure(2)
    assert store.login_locked(2) is True
    assert admin_client.post("/api/admin/users/2/unlock").status_code == 200
    assert store.login_locked(2) is False


def test_user_action_404_for_missing_user(admin_client):
    r = admin_client.post("/api/admin/users/999/disable")
    assert r.status_code == 404
