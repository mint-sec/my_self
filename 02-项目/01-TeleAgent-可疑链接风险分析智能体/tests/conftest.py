"""pytest 全局夹具。

关键：在任何 app 模块导入前清空密钥环境变量，
保证测试永远不发起真实的外部 API 调用（即使本机 .env 已填密钥）。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# 必须在导入 app.* 之前执行
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["DEEPSEEK_API_KEY"] = ""
os.environ["AUTO_SEED"] = "0"
os.environ.setdefault("VT_MIN_INTERVAL_SECONDS", "0")
os.environ["THREAT_DB_PATH"] = str(
    Path(__file__).resolve().parent / ".test-threats.db"
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402

from app.config import Settings  # noqa: E402
from app.threat_db import ThreatDB  # noqa: E402
from testdata import FakeProvider  # noqa: E402


@pytest.fixture()
def db(tmp_path) -> ThreatDB:
    """每个测试一个独立的临时威胁库。"""
    return ThreatDB(str(tmp_path / "threats.db"))


@pytest.fixture()
def settings() -> Settings:
    """无密钥配置：LLM 走模板，VT 走 not_configured（除非测试注入 Fake）。"""
    return Settings()


@pytest.fixture()
def fake_provider_factory():
    def _make(result) -> FakeProvider:
        return FakeProvider(result)
    return _make
