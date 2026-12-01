"""CLI 入口测试（skill 形态引擎通道，P4 验收项）。

全部用 FakeProvider 注入，绝不真实外呼（conftest 已清空密钥环境变量）。
覆盖：注入路径判定透传、输入校验失败、紧凑视图结构、命令行入口退出码。
"""

from __future__ import annotations

import json

import pytest

from app.cli import _compact_report, main, run_check
from testdata import URLSCAN_MODES, provider_for_mode, passive_provider_for


class TestRunCheck:
    async def test_injected_providers_return_report(self, db, settings):
        """注入 FakeProvider：判定透传，mode 如实标注，输出结构完整。"""
        provider = provider_for_mode("clean")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        result = await run_check(
            "https://cli-clean-test.org/", db=db,
            vt_provider=provider, urlscan_provider=urlscan,
            cf_provider=None, rdap_provider=None,
            deepseek_key="",
        )
        assert result["ok"] is True
        assert result["report"]["verdict_status"] == "no_known_threat_found"
        assert result["mode"]["virustotal"] is True
        assert result["mode"]["urlscan"] is True
        # 紧凑视图默认字段齐备
        r = result["report"]
        for field in ("verdict_status", "verdict_label", "risk_level", "explanation",
                      "evidence", "sources", "unknowns", "recommended_actions", "trace"):
            assert field in r, f"缺少字段 {field}"

    async def test_invalid_input_returns_error(self, db, settings):
        """非法输入：ok=false + 结构化错误，退出码语义由 main() 处理。"""
        result = await run_check("javascript:alert(1)", db=db,
                                 vt_provider=provider_for_mode("clean"),
                                 urlscan_provider=passive_provider_for(
                                     "no_report", URLSCAN_MODES))
        assert result["ok"] is False
        assert result["error"]["code"]
        assert result["error"]["message"]

    async def test_compact_trace_keeps_decision_chain(self, db, settings):
        """紧凑视图：trace 只保留决策链核心字段（step/stage/actor/decision/reason）。"""
        provider = provider_for_mode("clean")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        result = await run_check(
            "https://cli-trace-test.org/", db=db,
            vt_provider=provider, urlscan_provider=urlscan,
        )
        trace = result["report"]["trace"]
        assert trace, "trace 不应为空"
        for t in trace:
            assert set(t.keys()) == {"step", "stage", "actor", "decision", "reason"}
            assert t["stage"] and t["actor"]

    async def test_full_mode_returns_complete_report(self, db, settings):
        """--full：完整报告（trace 步骤含 observation/confidence 等全字段）。"""
        provider = provider_for_mode("clean")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        result = await run_check(
            "https://cli-full-test.org/", full=True, db=db,
            vt_provider=provider, urlscan_provider=urlscan,
        )
        t = result["report"]["trace"][0]
        assert "observation" in t and "action" in t  # 完整字段未裁剪

    async def test_domain_not_exist_via_cli(self, db, settings):
        """域名不存在硬规则：CLI 路径同样零配额拦截。"""
        from testdata import CF_MODES, RDAP_MODES

        result = await run_check(
            "https://this-domain-does-not-exist-zz9.com/login", db=db,
            vt_provider=provider_for_mode("clean"),
            urlscan_provider=passive_provider_for("no_report", URLSCAN_MODES),
            cf_provider=passive_provider_for("nxdomain", CF_MODES),
            rdap_provider=passive_provider_for("no_report", RDAP_MODES),
        )
        assert result["ok"] is True
        assert result["report"]["verdict_status"] == "invalid_link"


class TestCompactReportShape:
    def test_compact_report_trims_trace_only(self):
        """_compact_report：只裁剪 trace，其余字段原样。"""
        from app.schemas import Report
        from datetime import datetime, timezone

        base = Report.model_validate({
            "input_type": "url",
            "normalized_url": "https://example.com/",
            "hostname": "example.com",
            "risk_level": "low",
            "verdict_status": "no_known_threat_found",
            "verdict_label": "当前未发现已知威胁",
            "evidence": [], "sources": [],
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "unknowns": ["u1"], "recommended_actions": ["a1"], "errors": [],
            "explanation": {"text": "t", "provider": "template"},
            "trace": [{
                "step": 1, "stage": "tier1_local", "actor": "workflow",
                "action": "校验", "observation": "观察",
                "decision": "决定", "reason": "理由", "confidence": 0.9,
            }],
        })
        compact = _compact_report(base)
        assert compact["unknowns"] == ["u1"]
        assert compact["trace"][0] == {
            "step": 1, "stage": "tier1_local", "actor": "workflow",
            "decision": "决定", "reason": "理由",
        }


class TestCliMain:
    @pytest.mark.parametrize("bad", ["javascript:alert(1)", "not a url"])
    def test_invalid_url_exit_code_2(self, bad, capsys):
        """命令行入口：非法输入退出码 2，stdout 输出错误 JSON。"""
        code = main([bad])
        assert code == 2
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is False and out["error"]["code"]
