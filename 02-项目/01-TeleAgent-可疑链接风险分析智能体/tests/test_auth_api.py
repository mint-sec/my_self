"""认证模式 API 集成测试：登录墙、注册、体验桶扣费、BYO key 路由。

通过 reload app.config/app.main 切换 AUTH_ENABLED=1（conftest 默认关闭，
两套模式在同一测试进程内互不干扰）。
"""

from __future__ import annotations

import importlib
import sys

import pytest
from fastapi.testclient import TestClient

from app.schemas import (
    Evidence, Explanation, Report, SourceInfo, TraceStep,
)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("THREAT_DB_PATH", str(tmp_path / "threats.db"))
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "users.db"))
    monkeypatch.setenv("AUTO_SEED", "0")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "")
    monkeypatch.setenv("URLSCAN_API_KEY", "")
    monkeypatch.setenv("AUTH_ENABLED", "1")
    monkeypatch.setenv("MASTER_KEY", "gZ0FqPnQhXfjZ7LVoLZ5yY9HwM5CZQ3T4jJX2S5dQnA=")
    monkeypatch.setenv("JWT_SECRET", "integration-test-jwt-secret-0123456789")
    monkeypatch.setenv("JWT_EXPIRE_HOURS", "1")
    monkeypatch.setenv("ADMIN_USERNAME", "")
    monkeypatch.setenv("ADMIN_PASSWORD", "")
    # 小限额便于测试：外查日封顶 3、AI 日封顶 4、深度 1 次/分钟、注册 2 个/IP/天
    monkeypatch.setenv("QUOTA_EXTERNAL_DAILY", "3")
    monkeypatch.setenv("QUOTA_EXTERNAL_WINDOW", "4")
    monkeypatch.setenv("QUOTA_AI_DAILY", "4")
    monkeypatch.setenv("QUOTA_AI_WINDOW", "4")
    monkeypatch.setenv("RL_DEEP_PER_MINUTE", "1")
    monkeypatch.setenv("RL_ANALYZE_PER_MINUTE", "10")
    monkeypatch.setenv("RL_REGISTRATIONS_PER_IP_DAILY", "2")

    import app.config as config_mod
    import app.main as main_mod
    importlib.reload(config_mod)
    importlib.reload(main_mod)
    with TestClient(main_mod.app) as c:
        yield c


def _main():
    """取当前 reload 后的 app.main 模块（monkeypatch analyze 用）。"""
    return sys.modules["app.main"]


def _fake_report(vt_status: str = "no_report", us_status: str = "skipped",
                 vt_cached: bool = False, us_cached: bool = False,
                 ai_calls: int = 0) -> Report:
    """构造合成报告（用于验证扣费统计，不触发真实外查）。"""
    sources = [
        SourceInfo(name="virustotal", role="外部权威：URL 级历史信誉",
                   status=vt_status, cached=vt_cached),
        SourceInfo(name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                   status=us_status, cached=us_cached),
        SourceInfo(name="local_threat_db", role="本地威胁记录库", status="ok"),
    ]
    trace = [TraceStep(step=1, stage="tier1_local", actor="workflow", action="本地检测")]
    trace.extend(
        TraceStep(step=i + 2, stage="escalation_decision", actor="agent",
                  action="决策", decision="vt")
        for i in range(ai_calls)
    )
    return Report(
        input_type="url",
        normalized_url="https://example.com/",
        hostname="example.com",
        risk_level="low",
        verdict_status="no_known_threat_found",
        verdict_label="当前未发现已知威胁",
        evidence=[Evidence(id="vt:clean-report", category="informational",
                           source="virustotal", title="干净报告", detail="0 引擎报警")],
        sources=sources,
        checked_at="2026-10-28T00:00:00+00:00",
        unknowns=["测试未知项"],
        recommended_actions=["测试建议"],
        errors=[],
        explanation=Explanation(
            text="测试解释", provider="deepseek" if ai_calls else "template",
        ),
        trace=trace,
    )


class TestAuthWall:
    def test_analyze_requires_login(self, client):
        r = client.post("/api/analyze", json={"input": "https://example.com/"})
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "auth_required"

    def test_health_reports_auth_enabled(self, client):
        assert client.get("/api/health").json()["auth_enabled"] is True

    def test_auth_routes_404_when_disabled(self, tmp_path, monkeypatch):
        # 对照组：本地模式（默认 AUTH_ENABLED=0）下 auth 路由返回 404
        monkeypatch.setenv("THREAT_DB_PATH", str(tmp_path / "t.db"))
        monkeypatch.setenv("AUTO_SEED", "0")
        monkeypatch.setenv("AUTH_ENABLED", "0")
        import app.config as config_mod
        import app.main as main_mod
        importlib.reload(config_mod)
        importlib.reload(main_mod)
        with TestClient(main_mod.app) as c:
            assert c.post("/api/auth/login", json={
                "username": "x", "password": "y"
            }).status_code == 404


class TestRegisterLogin:
    def test_register_sets_cookie_and_trial_mode(self, client):
        r = client.post("/api/auth/register", json={
            "username": "alice", "password": "password-1",
        })
        assert r.status_code == 200
        assert r.json()["mode"] == "trial"
        assert "key_guide" in r.json()
        assert "linkguard_token" in r.cookies

        me = client.get("/api/auth/me")
        assert me.status_code == 200
        data = me.json()
        assert data["user"]["username"] == "alice"
        assert data["mode"] == "trial"
        assert data["quota"]["external"]["daily_limit"] == 3

    def test_register_duplicate_and_ip_limit(self, client):
        client.post("/api/auth/register", json={"username": "usr1", "password": "password-1"})
        dup = client.post("/api/auth/register", json={"username": "usr1", "password": "password-2"})
        assert dup.status_code == 400
        assert dup.json()["error"]["code"] == "username_taken"
        # TestClient 同 IP：第 3 个注册被限（上限 2）
        client.post("/api/auth/register", json={"username": "usr2", "password": "password-1"})
        limited = client.post("/api/auth/register", json={"username": "usr3", "password": "password-1"})
        assert limited.status_code == 429
        assert limited.json()["error"]["code"] == "reg_rate_limited"

    def test_login_flow_and_logout(self, client):
        client.post("/api/auth/register", json={"username": "bob", "password": "password-1"})
        client.post("/api/auth/logout")
        login = client.post("/api/auth/login", json={
            "username": "bob", "password": "wrong-pass-1",
        })
        assert login.status_code == 401
        ok = client.post("/api/auth/login", json={
            "username": "bob", "password": "password-1",
        })
        assert ok.status_code == 200
        assert client.get("/api/auth/me").json()["user"]["username"] == "bob"
        client.post("/api/auth/logout")
        assert client.get("/api/auth/me").status_code == 401

    def test_bearer_token_supported(self, client):
        client.post("/api/auth/register", json={"username": "carol", "password": "password-1"})
        client.post("/api/auth/logout")
        ok = client.post("/api/auth/login", json={
            "username": "carol", "password": "password-1",
        })
        token = ok.json().get("token")
        # login 响应不含 token（Cookie 模式）——从 set-cookie 头提取
        if not token:
            cookie_header = ok.headers.get("set-cookie", "")
            token = cookie_header.split("linkguard_token=")[1].split(";")[0] if "linkguard_token=" in cookie_header else ""
        r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["user"]["username"] == "carol"


class TestQuotaDeduction:
    def test_external_cost_counted_from_report(self, client):
        client.post("/api/auth/register", json={"username": "dave", "password": "password-1"})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="no_report", us_status="no_report")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r = client.post("/api/analyze", json={"input": "https://example.com/"})
            assert r.status_code == 200
        finally:
            monkey.undo()

        me = client.get("/api/auth/me").json()
        # VT no_report（1 点） + urlscan no_report（1 点） = 2 点
        assert me["quota"]["external"]["daily_used"] == 2

    def test_cached_hits_not_charged(self, client):
        client.post("/api/auth/register", json={"username": "erin", "password": "password-1"})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="ok", vt_cached=True)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r = client.post("/api/analyze", json={"input": "https://example.com/"})
            assert r.status_code == 200
        finally:
            monkey.undo()

        me = client.get("/api/auth/me").json()
        assert me["quota"]["external"]["daily_used"] == 0  # 缓存命中不扣

    def test_ai_cost_counted_from_trace(self, client):
        client.post("/api/auth/register", json={"username": "finn", "password": "password-1"})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="skipped", ai_calls=2)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r = client.post("/api/analyze", json={"input": "https://example.com/"})
            assert r.status_code == 200
        finally:
            monkey.undo()

        me = client.get("/api/auth/me").json()
        # 2 个 agent 步 + deepseek 解释 = 3 点
        assert me["quota"]["ai"]["daily_used"] == 3

    def test_deep_scan_blocked_when_daily_exhausted(self, client):
        client.post("/api/auth/register", json={"username": "gina", "password": "password-1"})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="no_report", us_status="no_report")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            # 日封顶 3：两次消耗 2+2=4 已超 → 第二次扣到 3 后第三次应被拦
            client.post("/api/analyze", json={"input": "https://a.com/"})
            client.post("/api/analyze", json={"input": "https://b.com/"})
            blocked = client.post("/api/analyze", json={
                "input": "https://c.com/", "deep_scan": True,
            })
        finally:
            monkey.undo()
        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "quota_exhausted"

    def test_deep_rate_limit_1_per_minute(self, client):
        client.post("/api/auth/register", json={"username": "hank", "password": "password-1"})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="skipped")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            assert client.post("/api/analyze", json={
                "input": "https://a.com/", "deep_scan": True,
            }).status_code == 200
            blocked = client.post("/api/analyze", json={
                "input": "https://b.com/", "deep_scan": True,
            })
        finally:
            monkey.undo()
        assert blocked.status_code == 429
        assert "每分钟" in blocked.json()["error"]["message"]


class TestUserKeyRouting:
    def test_settings_saved_encrypted_and_mode_switch(self, client):
        client.post("/api/auth/register", json={"username": "iris", "password": "password-1"})
        # 保存用户 key（应加密落库）
        r = client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "my-vt-key-abcdef123456",
        })
        assert r.status_code == 200
        assert "加密" in r.json()["message"]

        me = client.get("/api/auth/me").json()
        assert me["mode"] == "byo"
        vt = next(k for k in me["keys"] if k["name"] == "VIRUSTOTAL_API_KEY")
        assert vt["configured"] is True
        assert "my-vt-key-abcdef123456" not in (vt["masked_preview"] or "")

        # settings GET：掩码展示
        st = client.get("/api/settings").json()
        assert any(k["source"] == "user" for k in st["keys"])

        # 清除后回到体验模式
        client.delete("/api/settings/VIRUSTOTAL_API_KEY")
        assert client.get("/api/auth/me").json()["mode"] == "trial"

    def test_byo_all_keys_quota_not_consumed(self, client):
        """三个 key 全部自备 → 平台额度零消耗。"""
        client.post("/api/auth/register", json={"username": "jack", "password": "password-1"})
        for name, value in (
            ("VIRUSTOTAL_API_KEY", "byo-key-abcdef123456"),
            ("URLSCAN_API_KEY", "byo-scan-abcdef123456"),
            ("DEEPSEEK_API_KEY", "byo-ds-abcdef123456"),
        ):
            client.post("/api/settings", json={"key_name": name, "key_value": value})
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="no_report", us_status="no_report", ai_calls=2)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r = client.post("/api/analyze", json={"input": "https://example.com/"})
            assert r.status_code == 200
        finally:
            monkey.undo()

        me = client.get("/api/auth/me").json()
        assert me["quota"] is None  # BYO 用户不展示平台额度
        usage = client.app.state.user_store.get_daily_usage(me["user"]["id"])
        assert usage["external_points"] == 0
        assert usage["ai_points"] == 0

    def test_partial_byo_still_charged_for_platform_source(self, client):
        """只配了一个 key → 仍在用平台的那部分必须照常计费（V6-4 修复）。

        回归场景：只要配了任意一个 key，mode 就是 byo，旧逻辑因此整单不扣费；
        而未配的源其实回退到了平台实例——等于白用平台配额。
        现在按源计费：VT 自备不计，urlscan 与 DeepSeek 走平台照常扣。
        """
        client.post("/api/auth/register", json={"username": "jack", "password": "password-1"})
        client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "byo-key-abcdef123456",
        })
        main_mod = _main()

        async def fake_analyze(**kwargs):
            return _fake_report(vt_status="no_report", us_status="no_report", ai_calls=2)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r = client.post("/api/analyze", json={"input": "https://example.com/"})
            assert r.status_code == 200
        finally:
            monkey.undo()

        usage = client.app.state.user_store.get_daily_usage(
            client.get("/api/auth/me").json()["user"]["id"]
        )
        # urlscan 用的是平台实例 → 1 点；VT 自备 → 不计
        assert usage["external_points"] == 1
        # DeepSeek 也是平台 key → 2 个 agent 步 + 1 次解释 = 3 点
        assert usage["ai_points"] == 3

    def test_partial_byo_reports_platform_sources_honestly(self, client):
        """部分自备时 /api/auth/me 必须如实说明"还有哪些源在用平台额度"。"""
        client.post("/api/auth/register", json={"username": "jack", "password": "password-1"})
        client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "byo-key-abcdef123456",
        })
        me = client.get("/api/auth/me").json()
        assert me["mode"] == "byo"
        assert set(me["platform_sources"]) == {"urlscan", "DeepSeek"}
        assert "仍使用平台 key" in me["mode_note"]
        # 仍在被扣费 → 额度必须可见（全自备时才隐藏）
        assert me["quota"] is not None

    def test_repeat_detection_cached_not_charged(self, client):
        """P0.1 负缓存扣费逻辑（报告缓存过期场景）：

        报告级缓存（P0.2）平时会拦截重复请求；当其 TTL 被配置为 0（立即过期）
        时检测流程重跑，此时 Provider 层负缓存命中（sources.cached=True）→
        _count_external_cost 跳过缓存命中项 → 外查扣 0 点。
        """
        client.post("/api/auth/register", json={"username": "kate", "password": "password-1"})
        main_mod = _main()
        # 报告缓存立即过期，强制每次重跑检测流程
        main_mod.settings.report_cache_ttl_minutes = 0
        calls = []

        async def fake_analyze(**kwargs):
            calls.append(1)
            # 模拟 Provider 层负缓存命中：外查全部 cached=True（未真实消耗）
            return _fake_report(
                vt_status="no_report", us_status="no_report",
                vt_cached=True, us_cached=True,
            )

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r1 = client.post("/api/analyze", json={"input": "https://repeat-test.org/a"})
            assert r1.status_code == 200
            r2 = client.post("/api/analyze", json={"input": "https://repeat-test.org/a"})
            assert r2.status_code == 200
        finally:
            monkey.undo()

        assert len(calls) == 2  # 报告缓存过期 → 两次都重跑了检测
        me = client.get("/api/auth/me").json()
        # 两次的 sources 全部 cached=True → 外查 0 点（而非 2×2=4）
        assert me["quota"]["external"]["daily_used"] == 0


class TestReportCache:
    """V5-P0.2 报告级缓存：重复检测直接复用报告，外查/AI 全零消耗。"""

    def test_second_detection_served_from_cache_zero_cost(self, client):
        """同一 URL 短时间内第二次检测：analyze 根本不被调用（直接返回缓存报告），
        external/ai 日用量零增长，报告带缓存说明。"""
        client.post("/api/auth/register", json={"username": "lily", "password": "password-1"})
        main_mod = _main()
        analyze_calls = []

        async def fake_analyze(**kwargs):
            analyze_calls.append(kwargs.get("raw_input"))
            return _fake_report(vt_status="no_report", us_status="no_report", ai_calls=2)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            r1 = client.post("/api/analyze", json={"input": "https://cache-test.org/x"})
            assert r1.status_code == 200
            r2 = client.post("/api/analyze", json={"input": "https://cache-test.org/x"})
            assert r2.status_code == 200
        finally:
            monkey.undo()

        # 第二次未重跑检测流程
        assert len(analyze_calls) == 1
        # 第二次报告：同一份结论 + 缓存说明 note
        assert r2.json()["verdict_status"] == r1.json()["verdict_status"]
        assert any("缓存结果" in n for n in r2.json()["notes"])
        # 额度：第一次 external 2 + AI 3；第二次零扣 → 不变
        me = client.get("/api/auth/me").json()
        assert me["quota"]["external"]["daily_used"] == 2
        assert me["quota"]["ai"]["daily_used"] == 3

    def test_cache_key_includes_deep_scan(self, client):
        """深度开关不同 → 缓存键不同：deep_scan 结果不会串到普通检测。"""
        client.post("/api/auth/register", json={"username": "mike", "password": "password-1"})
        main_mod = _main()
        calls = []

        async def fake_analyze(**kwargs):
            calls.append(kwargs.get("deep_scan"))
            return _fake_report(vt_status="ok")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            client.post("/api/analyze", json={"input": "https://key-test.org/"})
            client.post("/api/analyze", json={"input": "https://key-test.org/", "deep_scan": True})
            # 同 deep_scan 值再查一次 → 命中各自的缓存
            client.post("/api/analyze", json={"input": "https://key-test.org/"})
            client.post("/api/analyze", json={"input": "https://key-test.org/", "deep_scan": True})
        finally:
            monkey.undo()
        # 只跑了两次真实检测（False 和 True 各一）
        assert sorted(calls) == [False, True]

    def test_failed_report_not_cached(self, client):
        """check_failed 报告不缓存：重复查询允许立即重试。"""
        client.post("/api/auth/register", json={"username": "nina", "password": "password-1"})
        main_mod = _main()
        calls = []

        async def fake_analyze(**kwargs):
            calls.append(1)
            rep = _fake_report(vt_status="error", us_status="skipped")
            # 修改 verdict 为 check_failed（外查全失败场景）
            data = rep.model_dump()
            data["verdict_status"] = "check_failed"
            data["verdict_label"] = "检测未能完成"
            data["risk_level"] = "unknown"
            from app.schemas import Report as R
            return R.model_validate(data)

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            client.post("/api/analyze", json={"input": "https://fail-test.org/"})
            r2 = client.post("/api/analyze", json={"input": "https://fail-test.org/"})
        finally:
            monkey.undo()
        assert r2.status_code == 200
        assert len(calls) == 2  # 失败报告未缓存，第二次重新检测
        assert not any("缓存结果" in n for n in r2.json()["notes"])

    def test_cache_ttl_expiry_reruns(self, client, tmp_path):
        """TTL 过期后缓存失效，重新跑完整检测。"""
        client.post("/api/auth/register", json={"username": "olaf", "password": "password-1"})
        main_mod = _main()
        calls = []

        async def fake_analyze(**kwargs):
            calls.append(1)
            return _fake_report(vt_status="ok")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            client.post("/api/analyze", json={"input": "https://ttl-test.org/"})
            # 手动把缓存时间改到 31 分钟前（绕过真实等待）
            db = client.app.state.db
            from datetime import datetime, timedelta, timezone

            old = (datetime.now(timezone.utc) - timedelta(minutes=31)).isoformat()
            db._conn.execute(
                "UPDATE report_cache SET created_at = ?", (old,)
            )
            db._conn.commit()
            client.post("/api/analyze", json={"input": "https://ttl-test.org/"})
        finally:
            monkey.undo()
        assert len(calls) == 2  # 过期后重跑

    def test_byo_user_also_served_from_cache(self, client):
        """BYO 用户重复查询同样吃报告缓存（省自己的 key 配额）。"""
        client.post("/api/auth/register", json={"username": "pete", "password": "password-1"})
        client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "byo-key-abcdef123456",
        })
        main_mod = _main()
        calls = []

        async def fake_analyze(**kwargs):
            calls.append(1)
            return _fake_report(vt_status="ok")

        monkey = pytest.MonkeyPatch()
        monkey.setattr(main_mod, "analyze", fake_analyze)
        try:
            client.post("/api/analyze", json={"input": "https://byo-cache.org/"})
            r2 = client.post("/api/analyze", json={"input": "https://byo-cache.org/"})
        finally:
            monkey.undo()
        assert len(calls) == 1
        assert any("缓存结果" in n for n in r2.json()["notes"])
