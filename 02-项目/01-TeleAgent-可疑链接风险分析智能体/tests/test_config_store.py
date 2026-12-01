"""BYO Key 配置存储与设置 API 测试。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config_store import CONFIGURABLE_KEYS, ConfigStore


class TestConfigStore:
    def test_set_and_get(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        store.set("VIRUSTOTAL_API_KEY", "vt-secret-key-123456")
        assert store.get("VIRUSTOTAL_API_KEY") == "vt-secret-key-123456"

    def test_overwrite(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        store.set("DEEPSEEK_API_KEY", "old-key-00000000")
        store.set("DEEPSEEK_API_KEY", "new-key-99999999")
        assert store.get("DEEPSEEK_API_KEY") == "new-key-99999999"

    def test_clear(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        store.set("VIRUSTOTAL_API_KEY", "k" * 20)
        assert store.clear("VIRUSTOTAL_API_KEY") is True
        assert store.get("VIRUSTOTAL_API_KEY") is None
        assert store.clear("VIRUSTOTAL_API_KEY") is False  # 再清返回 False

    def test_only_configurable_keys(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        with pytest.raises(ValueError):
            store.set("SOME_RANDOM_ENV", "x")

    def test_status_masked_never_full_key(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        secret = "abcdef1234567890abcdef"
        store.set("VIRUSTOTAL_API_KEY", secret)
        st = store.status("VIRUSTOTAL_API_KEY", "")
        assert st.configured is True
        assert st.source == "byo"
        assert secret not in (st.masked_preview or "")
        assert "****" in (st.masked_preview or "")

    def test_status_falls_back_to_env(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        st = store.status("VIRUSTOTAL_API_KEY", "env-loaded-key")
        assert st.configured is True
        assert st.source == "env"

    def test_byo_overrides_env_in_status(self, tmp_path):
        store = ConfigStore(str(tmp_path / "cfg.db"))
        store.set("VIRUSTOTAL_API_KEY", "byo-key-12345678")
        st = store.status("VIRUSTOTAL_API_KEY", "env-key")
        assert st.source == "byo"  # 自填优先展示


class TestSettingsAPI:
    @pytest.fixture()
    def client(self, tmp_path, monkeypatch):
        monkeypatch.setenv("THREAT_DB_PATH", str(tmp_path / "api.db"))
        monkeypatch.setenv("AUTO_SEED", "0")
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
        monkeypatch.setenv("DEEPSEEK_API_KEY", "")
        monkeypatch.setenv("URLSCAN_API_KEY", "")
        # 重新加载 settings 单例（测试隔离）
        import importlib
        import app.config as config_mod
        importlib.reload(config_mod)
        import app.main as main_mod
        importlib.reload(main_mod)
        with TestClient(main_mod.app) as c:
            yield c

    def test_get_settings_returns_status_not_secret(self, client):
        r = client.get("/api/settings")
        assert r.status_code == 200
        data = r.json()
        names = [k["name"] for k in data["keys"]]
        assert names == ["VIRUSTOTAL_API_KEY", "URLSCAN_API_KEY", "DEEPSEEK_API_KEY"]
        for k in data["keys"]:
            assert "configured" in k
            assert "key_value" not in k  # 永不回显密钥

    def test_post_then_get_masked(self, client):
        secret = "my-vt-key-abcdefghij"
        r = client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": secret,
        })
        assert r.status_code == 200
        assert r.json()["configured"] is True
        # 再读状态：掩码展示，不含完整密钥
        data = client.get("/api/settings").json()
        vt = data["keys"][0]
        assert vt["configured"] is True
        assert vt["source"] == "byo"
        assert secret not in vt["masked_preview"]

    def test_post_rejects_short_key(self, client):
        r = client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "short",
        })
        assert r.status_code == 422  # pydantic min_length=8

    def test_post_rejects_unknown_key(self, client):
        r = client.post("/api/settings", json={
            "key_name": "HACKED_KEY", "key_value": "x" * 20,
        })
        assert r.status_code == 422

    def test_delete_clears_key(self, client):
        client.post("/api/settings", json={
            "key_name": "URLSCAN_API_KEY", "key_value": "us-key-123456789",
        })
        r = client.delete("/api/settings/URLSCAN_API_KEY")
        assert r.status_code == 200
        assert r.json()["cleared"] is True
        data = client.get("/api/settings").json()
        us = data["keys"][1]
        assert us["configured"] is False

    def test_health_reflects_byo_key(self, client):
        # 未配置时
        assert client.get("/api/health").json()["virustotal_configured"] is False
        # 自填后（无重启）
        client.post("/api/settings", json={
            "key_name": "VIRUSTOTAL_API_KEY", "key_value": "fresh-key-123456",
        })
        assert client.get("/api/health").json()["virustotal_configured"] is True
