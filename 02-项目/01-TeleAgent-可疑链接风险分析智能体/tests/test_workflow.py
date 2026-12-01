"""工作流编排与统一报告结构测试（P2 核心验收项）。

用 FakeProvider 驱动固定测试集（testdata.FIXED_TEST_CASES），
逐场景验证六态判定、证据可追溯、未知项诚实声明与错误处理；
V4-1 起覆盖：域名不存在硬规则、深度检测覆盖、二轮决策、判定建议权、检测历史。
"""

from __future__ import annotations

import json
from datetime import datetime

import httpx
import pytest

from app.url_utils import UrlValidationError, normalize_url
from app.workflow import analyze
from testdata import (
    CF_MODES,
    FIXED_TEST_CASES,
    FORBIDDEN_ABSOLUTE_PHRASES,
    RDAP_MODES,
    URLSCAN_MODES,
    passive_provider_for,
    provider_for_mode,
)


async def _run_case(case: dict, db, settings) -> tuple:
    """执行一条固定用例，返回 (report, vt_calls, urlscan_calls)。"""
    url = case["url"]

    if case.get("seed_db"):
        nu = normalize_url(url)
        db.upsert(nu.url_id, nu.normalized_url, nu.hostname, source="openphish",
                  validity_days=14.0)
    if case.get("seed_db_expired"):
        nu = normalize_url(url)
        db.upsert(nu.url_id, nu.normalized_url, nu.hostname, source="openphish",
                  validity_days=-1.0)  # 立即过期
    if case.get("seed_db_untrusted"):
        nu = normalize_url(url)
        db.upsert(nu.url_id, nu.normalized_url, nu.hostname, source="random_feed",
                  validity_days=14.0)  # 来源不可信

    provider = provider_for_mode(case["vt_mode"])
    cf = passive_provider_for(case.get("cf_mode"), CF_MODES)
    rdap = passive_provider_for(case.get("rdap_mode"), RDAP_MODES)
    urlscan = passive_provider_for(case.get("urlscan_mode"), URLSCAN_MODES)
    report = await analyze(
        url, "url", db=db, vt_provider=provider, settings=settings,
        cf_provider=cf, rdap_provider=rdap,
        urlscan_provider=urlscan,
        deep_scan=bool(case.get("deep_scan")),
    )
    return report, provider.calls, (urlscan.calls if urlscan else 0)


class TestReportStructure:
    """统一结构：方案第 5 节要求的全部字段都必须存在且类型正确。"""

    REQUIRED_FIELDS = [
        "input_type", "normalized_url", "hostname", "risk_level", "verdict_status",
        "evidence", "sources", "checked_at", "unknowns", "recommended_actions",
        "errors", "explanation",
    ]

    async def test_all_fields_present(self, db, settings):
        report, _, _ = await _run_case(FIXED_TEST_CASES[0], db, settings)
        as_dict = report.model_dump()
        for field_name in self.REQUIRED_FIELDS:
            assert field_name in as_dict, f"缺少字段 {field_name}"
        assert datetime.fromisoformat(report.checked_at)

    async def test_no_absolute_safety_claims_anywhere(self, db, settings):
        """诚实性约束：任何场景的任何文本字段都不得出现“绝对安全”类表述。"""
        for case in FIXED_TEST_CASES:
            report, _, _ = await _run_case(case, db, settings)
            serialized = json.dumps(report.model_dump(), ensure_ascii=False)
            for phrase in FORBIDDEN_ABSOLUTE_PHRASES:
                assert phrase not in serialized, (
                    f"[{case['name']}] 报告中出现违禁表述：{phrase}"
                )

    async def test_no_known_threat_always_carries_caveats(self, db, settings):
        """“未发现已知威胁”必须附带不确定性说明。"""
        for case in FIXED_TEST_CASES:
            if case["expected"] != "no_known_threat_found":
                continue
            report, _, _ = await _run_case(case, db, settings)
            assert report.unknowns, f"[{case['name']}] 未知项为空"
            joined = " ".join(report.unknowns)
            assert ("不代表" in joined or "不等于" in joined or "未知" in joined), (
                f"[{case['name']}] 未知项缺少诚实声明：{report.unknowns}"
            )


class TestVerdicts:
    @pytest.mark.parametrize("case", FIXED_TEST_CASES, ids=lambda c: c["name"])
    async def test_fixed_set(self, case, db, settings):
        report, vt_calls, urlscan_calls = await _run_case(case, db, settings)
        assert report.verdict_status == case["expected"], (
            f"[{case['name']}] 期望 {case['expected']}，实际 {report.verdict_status}；"
            f"证据={[e.id for e in report.evidence]}"
        )
        # 每个场景都必须有建议动作与非空解释
        assert report.recommended_actions
        assert report.explanation.text
        # 可选：VT 调用次数断言（验证分流是否真的节省了配额）
        if "expect_vt_calls" in case:
            assert vt_calls == case["expect_vt_calls"], (
                f"[{case['name']}] 期望 VT 调用 {case['expect_vt_calls']} 次，"
                f"实际 {vt_calls} 次"
            )
        if "expect_urlscan_calls" in case:
            assert urlscan_calls == case["expect_urlscan_calls"], (
                f"[{case['name']}] 期望 urlscan 调用 {case['expect_urlscan_calls']} 次，"
                f"实际 {urlscan_calls} 次"
            )

    async def test_local_hit_skips_external_call(self, db, settings):
        case = next(c for c in FIXED_TEST_CASES if c.get("seed_db"))
        report, calls, _ = await _run_case(case, db, settings)
        assert calls == 0
        vt_source = next(s for s in report.sources if s.name == "virustotal")
        assert vt_source.status == "skipped"

    async def test_vt_reputable_hit_written_back_to_db(self, db, settings):
        case = next(c for c in FIXED_TEST_CASES if c["vt_mode"] == "reputable")
        report, _, _ = await _run_case(case, db, settings)
        assert report.verdict_status == "malicious_evidence"
        nu = normalize_url(case["url"])
        record = db.lookup(nu.url_id)
        assert record is not None and record.source == "virustotal"

    async def test_timeout_error_recorded(self, db, settings):
        case = next(c for c in FIXED_TEST_CASES if c["vt_mode"] == "timeout"
                    and c["expected"] == "check_failed")
        report, _, _ = await _run_case(case, db, settings)
        assert any(e.stage == "virustotal" and e.code == "timeout" for e in report.errors)
        assert report.explanation.text  # 检测失败也必须有解释

    async def test_explanation_falls_back_to_template_without_key(self, db, settings):
        case = FIXED_TEST_CASES[0]
        report, _, _ = await _run_case(case, db, settings)
        assert report.explanation.provider == "template"
        assert report.explanation.note and "未配置" in report.explanation.note


class TestInvalidInputs:
    @pytest.mark.parametrize("bad_input", [
        "javascript:alert(1)",
        "ftp://example.com/",
        "not a url at all",
        "",
    ])
    async def test_invalid_input_raises_before_any_query(self, bad_input, db, settings):
        provider = provider_for_mode("clean")
        with pytest.raises(UrlValidationError):
            await analyze(bad_input, "url", db=db, vt_provider=provider, settings=settings)
        assert provider.calls == 0  # 非法输入绝不触发外部查询


class TestEvidenceTraceability:
    async def test_every_evidence_has_source_and_category(self, db, settings):
        for case in FIXED_TEST_CASES:
            report, _, _ = await _run_case(case, db, settings)
            for ev in report.evidence:
                assert ev.source, f"[{case['name']}] 证据 {ev.id} 缺少来源"
                assert ev.category in (
                    "malicious_evidence", "suspicious_signal", "informational", "positive"
                )
                assert ev.title and ev.detail

    async def test_malicious_verdict_has_malicious_evidence(self, db, settings):
        for case in FIXED_TEST_CASES:
            if case["expected"] != "malicious_evidence":
                continue
            report, _, _ = await _run_case(case, db, settings)
            assert any(e.category == "malicious_evidence" for e in report.evidence)


# =====================================================================
# V4-1：域名不存在硬规则 / 深度检测覆盖 / 二轮决策 / 判定建议权 / 检测历史
# =====================================================================


class TestDomainNotExist:
    """V3-1a 硬规则：双 DNS NXDOMAIN + 注册局无记录 → invalid_link，零配额。"""

    async def test_invalid_link_full_flow(self, db, settings):
        case = next(
            c for c in FIXED_TEST_CASES
            if c["name"].startswith("域名不存在硬规则")
        )
        report, vt_calls, urlscan_calls = await _run_case(case, db, settings)
        assert report.verdict_status == "invalid_link"
        assert report.verdict_label == "链接无效（域名不存在）"
        assert report.risk_level == "low"
        assert vt_calls == 0 and urlscan_calls == 0  # 零配额红线
        # 综合硬规则证据存在且可追溯
        assert any(e.id == "domain:not-exist" for e in report.evidence)
        assert any(e.id == "cf:nxdomain" for e in report.evidence)
        # 两个外部源都标记为 skipped（原因是域名不存在）
        vt_source = next(s for s in report.sources if s.name == "virustotal")
        us_source = next(s for s in report.sources if s.name == "urlscan")
        assert vt_source.status == "skipped" and "域名不存在" in vt_source.detail
        assert us_source.status == "skipped"
        # trace 有硬规则步骤，且不出现升级决策（Tier 3 被整体跳过）
        hard = [t for t in report.trace if "域名不存在硬规则" in (t.action or "")]
        assert hard and hard[0].decision and "零配额" in hard[0].decision
        assert not any(t.stage == "escalation_decision" for t in report.trace)
        # 建议动作与解释都有内容（不落入"检测失败"话术）
        assert report.recommended_actions
        assert "打不开" in report.explanation.headline
        # 诚实性：内网域名声明存在
        joined = " ".join(report.unknowns + [report.explanation.text])
        assert "内网" in joined or "专用网络" in joined

    async def test_nxdomain_without_rdap_not_found_still_queries(self, db, settings):
        """双 NXDOMAIN 但 RDAP 有记录（罕见）：硬规则不触发，正常走完整检测。"""
        case = next(
            c for c in FIXED_TEST_CASES
            if c["name"].startswith("双NXDOMAIN但RDAP有记录")
        )
        report, vt_calls, _ = await _run_case(case, db, settings)
        assert report.verdict_status != "invalid_link"
        assert vt_calls == 1  # 正常外查，没有因单一信号误杀


class TestDeepScan:
    """V4-2（后端部分）：deep_scan=True 覆盖智能体工具选择，可用源全查。"""

    async def test_deep_scan_overrides_agent_and_queries_all(self, db, settings):
        case = next(
            c for c in FIXED_TEST_CASES
            if c["name"].startswith("深度检测覆盖智能体决策")
        )
        report, vt_calls, urlscan_calls = await _run_case(case, db, settings)
        assert vt_calls == 1 and urlscan_calls == 1
        # trace 记录用户覆盖步骤（actor=user）
        steps = [t for t in report.trace if t.stage == "escalation_decision"]
        assert steps and steps[0].actor == "user"
        assert "深度检测" in steps[0].action

    async def test_deep_scan_without_any_key_still_safe(self, db, settings):
        """无密钥时 deep_scan 不会崩溃：错误路径单一，Provider 自报 not_configured。"""
        provider = provider_for_mode("not_configured")
        urlscan = passive_provider_for("error", URLSCAN_MODES)
        report = await analyze(
            # 注意避开 ≥4 连字符/≥6 层子域等可疑特征，保证"无可疑信号"前置成立
            "https://clean-website-example.org/", "url", db=db,
            vt_provider=provider, settings=settings,
            urlscan_provider=urlscan, deep_scan=True,
        )
        # 两个源都失败且无可疑信号 → check_failed（硬规则，agent 不介入）
        assert report.verdict_status == "check_failed"
        steps = [t for t in report.trace if t.stage == "escalation_decision"]
        assert steps and steps[0].actor == "user"


class TestSecondRound:
    """V4-1 二轮决策：第一轮未定性时，agent 权衡是否补查另一源（最多两轮）。"""

    @staticmethod
    def _multi_agent_client(
        escalation: str, second_round: str, verdict: str,
    ) -> httpx.AsyncClient:
        """构造按 system prompt 分发的 MockTransport client（三种智能体 + 解释器）。"""

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            system = body["messages"][0]["content"]
            if "升级决策智能体" in system:
                content = escalation
            elif "二轮决策智能体" in system:
                content = second_round
            elif "判定建议智能体" in system:
                content = verdict
            else:  # 解释器（llm.py）
                content = json.dumps({
                    "headline": "测试解释", "warning": None, "risks": [],
                    "what_if_clicked": None, "remediation": [],
                    "summary": "测试解释摘要。",
                }, ensure_ascii=False)
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })

        return httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )

    async def test_second_round_queries_other_source(self, db, settings):
        """第一轮只查 VT（agent 决策 vt）→ 二轮决策 query_other → 补查 urlscan。"""
        settings.deepseek_api_key = "test-key"
        provider = provider_for_mode("no_report")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        client = self._multi_agent_client(
            escalation=json.dumps({
                "decision": "vt", "reason": "先查URL级信誉",
                "confidence": 0.8,
            }, ensure_ascii=False),
            second_round=json.dumps({
                "action": "query_other", "reason": "VT无报告但域名陌生，urlscan可补页面证据",
                "confidence": 0.7,
            }, ensure_ascii=False),
            verdict=json.dumps({
                "verdict": "inconclusive", "reason": "两源均无记录，证据不足",
                "confidence": 0.6,
            }, ensure_ascii=False),
        )
        try:
            report = await analyze(
                "https://two-round-escalation-test.org/", "url", db=db,
                vt_provider=provider, settings=settings,
                urlscan_provider=urlscan, llm_client=client,
            )
        finally:
            await client.aclose()
        # 两源都被查询
        assert provider.calls == 1
        assert urlscan.calls == 1
        # trace 有二轮决策步骤
        second = [t for t in report.trace if t.stage == "second_round_decision"]
        assert second and second[0].decision == "query_other"
        assert second[0].actor == "agent"
        # 判定走了智能体建议（inconclusive）
        assert report.verdict_status == "inconclusive"
        suggestion = [t for t in report.trace if t.stage == "verdict_suggestion"]
        assert suggestion and suggestion[0].actor == "agent"

    async def test_second_round_conclude_saves_quota(self, db, settings):
        """二轮决策 conclude → 不补查（省配额），urlscan 保持未调用。"""
        settings.deepseek_api_key = "test-key"
        provider = provider_for_mode("no_report")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        client = self._multi_agent_client(
            escalation=json.dumps({
                "decision": "vt", "reason": "先查URL级信誉",
                "confidence": 0.8,
            }, ensure_ascii=False),
            second_round=json.dumps({
                "action": "conclude", "reason": "新钓鱼站两源大概率都无记录，不值得再查",
                "confidence": 0.75,
            }, ensure_ascii=False),
            verdict=json.dumps({
                "verdict": "no_known_threat_found",
                "reason": "查询完成且干净（不等于安全）",
                "confidence": 0.6,
            }, ensure_ascii=False),
        )
        try:
            report = await analyze(
                "https://two-round-conclude-test.org/", "url", db=db,
                vt_provider=provider, settings=settings,
                urlscan_provider=urlscan, llm_client=client,
            )
        finally:
            await client.aclose()
        assert provider.calls == 1
        assert urlscan.calls == 0  # 二轮收手，省一次配额
        second = [t for t in report.trace if t.stage == "second_round_decision"]
        assert second and second[0].decision == "conclude"
        assert report.verdict_status == "no_known_threat_found"

    async def test_fallback_never_triggers_second_round(self, db, settings):
        """无密钥回退（both 全查）→ 剩余源为空 → 二轮决策不触发（行为与 V3 一致）。"""
        provider = provider_for_mode("no_report")
        urlscan = passive_provider_for("no_report", URLSCAN_MODES)
        report = await analyze(
            "https://fallback-no-second-round.org/", "url", db=db,
            vt_provider=provider, settings=settings,
            urlscan_provider=urlscan,
        )
        assert provider.calls == 1 and urlscan.calls == 1
        assert not any(t.stage == "second_round_decision" for t in report.trace)


class TestVerdictSuggestion:
    """V4-1 判定建议权：硬规则否决 + agent 建议 + 回退红线。"""

    async def test_no_key_falls_back_to_rule_verdict(self, db, settings):
        """无密钥：回退规则判定，行为与 V3 硬编码逻辑一致。"""
        provider = provider_for_mode("weak")  # 弱证据：1 个非主流引擎
        report = await analyze(
            "https://verdict-fallback-weak-test.org/", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        assert report.verdict_status == "inconclusive"
        suggestion = [t for t in report.trace if t.stage == "verdict_suggestion"]
        assert suggestion and suggestion[0].actor == "workflow"  # 回退时 actor 是 workflow

    async def test_agent_suggestion_adopted(self, db, settings):
        """agent 建议 inconclusive 被采纳（正常路径）。"""
        settings.deepseek_api_key = "test-key"
        provider = provider_for_mode("no_report")

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            system = body["messages"][0]["content"]
            if "升级决策智能体" in system:
                content = json.dumps({
                    "decision": "both", "reason": "双源复核", "confidence": 0.8,
                }, ensure_ascii=False)
            elif "二轮决策智能体" in system:
                content = json.dumps({
                    "action": "conclude", "reason": "已双源", "confidence": 0.9,
                }, ensure_ascii=False)
            elif "判定建议智能体" in system:
                content = json.dumps({
                    "verdict": "no_known_threat_found",
                    "reason": "两源均无记录且无可疑信号，未发现已知威胁（不等于安全）",
                    "confidence": 0.7,
                }, ensure_ascii=False)
            else:
                content = json.dumps({
                    "headline": "t", "warning": None, "risks": [],
                    "what_if_clicked": None, "remediation": [], "summary": "s",
                }, ensure_ascii=False)
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        try:
            report = await analyze(
                "https://verdict-agent-adopted-test.org/", "url", db=db,
                vt_provider=provider, settings=settings, llm_client=client,
            )
        finally:
            await client.aclose()
        assert report.verdict_status == "no_known_threat_found"
        suggestion = [t for t in report.trace if t.stage == "verdict_suggestion"]
        assert suggestion and suggestion[0].actor == "agent"
        assert report.trace[-1].reason and "采纳" in report.trace[-1].reason

    async def test_hard_rule_veto_when_agent_suggests_clean(self, db, settings):
        """硬约束否决：存在可疑信号时 agent 建议未发现威胁 → 被否决回退 suspicious。"""
        settings.deepseek_api_key = "test-key"
        # paypa1 仿冒信号（suspicious）+ VT 无报告
        provider = provider_for_mode("no_report")

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            system = body["messages"][0]["content"]
            if "升级决策智能体" in system:
                content = json.dumps({
                    "decision": "vt", "reason": "复核", "confidence": 0.8,
                }, ensure_ascii=False)
            elif "二轮决策智能体" in system:
                content = json.dumps({
                    "action": "query_other", "reason": "补页面证据",
                    "confidence": 0.6,
                }, ensure_ascii=False)
            elif "判定建议智能体" in system:
                # 违反硬约束的建议：有可疑信号却判"未发现威胁"
                content = json.dumps({
                    "verdict": "no_known_threat_found",
                    "reason": "引擎未报警", "confidence": 0.9,
                }, ensure_ascii=False)
            else:
                content = json.dumps({
                    "headline": "t", "warning": None, "risks": [],
                    "what_if_clicked": None, "remediation": [], "summary": "s",
                }, ensure_ascii=False)
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        try:
            report = await analyze(
                "http://paypa1-hard-rule-veto-test.top/verify-account", "url",
                db=db, vt_provider=provider, settings=settings, llm_client=client,
            )
        finally:
            await client.aclose()
        # 硬规则否决生效：最终判定 suspicious，不是 no_known_threat_found
        assert report.verdict_status == "suspicious"
        # trace 记录否决原因
        final = report.trace[-1]
        assert final.reason and "否决" in final.reason
        # errors 里有否决记录
        assert any(e.stage == "verdict_agent" and "硬约束" in e.message
                   for e in report.errors)

    async def test_malicious_veto_skips_agent_entirely(self, db, settings):
        """恶意证据一票否决：agent 完全不被调用（无 verdict_suggestion 步骤）。"""
        settings.deepseek_api_key = "test-key"
        provider = provider_for_mode("reputable")
        report = await analyze(
            "https://malicious-veto-test.com/login", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        assert report.verdict_status == "malicious_evidence"
        assert not any(t.stage == "verdict_suggestion" for t in report.trace)
        final = report.trace[-1]
        assert final.reason and "一票否决" in final.reason

    async def test_weak_authority_veto_integrated(self, db, settings):
        """B1 集成：弱引擎报警时 agent 建议「未发现威胁」→ 硬规则否决回退 inconclusive。"""
        settings.deepseek_api_key = "test-key"
        provider = provider_for_mode("weak")  # 1 个非主流引擎报警

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            system = body["messages"][0]["content"]
            if "升级决策智能体" in system:
                content = json.dumps({
                    "decision": "vt", "reason": "复核", "confidence": 0.8,
                }, ensure_ascii=False)
            elif "二轮决策智能体" in system:
                content = json.dumps({
                    "action": "conclude", "reason": "已足够", "confidence": 0.7,
                }, ensure_ascii=False)
            elif "判定建议智能体" in system:
                # 违反 B1 硬约束：有引擎报警却判"未发现威胁"
                content = json.dumps({
                    "verdict": "no_known_threat_found",
                    "reason": "只有一个小引擎报警，未发现威胁", "confidence": 0.85,
                }, ensure_ascii=False)
            else:
                content = json.dumps({
                    "headline": "t", "warning": None, "risks": [],
                    "what_if_clicked": None, "remediation": [], "summary": "s",
                }, ensure_ascii=False)
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        try:
            report = await analyze(
                "https://weak-veto-integrated-test.org/", "url", db=db,
                vt_provider=provider, settings=settings, llm_client=client,
            )
        finally:
            await client.aclose()
        # 否决生效：弱证据 → inconclusive（不是 agent 建议的 no_known_threat_found）
        assert report.verdict_status == "inconclusive"
        final = report.trace[-1]
        assert final.reason and "否决" in final.reason
        assert any(e.stage == "verdict_agent" and "硬约束" in e.message
                   for e in report.errors)


class TestDetectionHistory:
    """V4-5（数据层）：检测结论落库 + 域名记忆注入决策上下文。"""

    async def test_verdict_recorded_and_stats(self, db, settings):
        provider = provider_for_mode("clean")
        await analyze(
            "https://history-record-test.org/", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        stats = db.hostname_stats("history-record-test.org")
        assert stats["count"] == 1
        assert stats["last_verdict"] == "no_known_threat_found"
        assert stats["verdict_counts"] == {"no_known_threat_found": 1}
        # 其他域名不受影响
        assert db.hostname_stats("other-host.org")["count"] == 0

    async def test_second_detection_shows_memory_in_trace(self, db, settings):
        """同一域名第二次检测：trace 首步展示历史检测结论。"""
        provider = provider_for_mode("clean")
        first = await analyze(
            "https://memory-trace-test.org/a", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        assert "首次检测" in first.trace[0].observation
        second = await analyze(
            "https://memory-trace-test.org/b", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        assert "历史检测 1 次" in second.trace[0].observation
        assert "no_known_threat_found" in second.trace[0].observation

    def test_hostname_stats_max_rows_cap(self, tmp_path):
        """max_rows 聚合上限：防止历史无限增长拖慢查询。"""
        from app.threat_db import ThreatDB
        db = ThreatDB(str(tmp_path / "cap.db"))
        for i in range(250):
            db.record_detection("cap-test.org", "suspicious", f"url-{i}")
        stats = db.hostname_stats("cap-test.org", max_rows=200)
        assert stats["count"] == 200  # 截断到上限
        db.close()

    def test_seed_lines_renews_same_source_and_keeps_foreign(self, tmp_path):
        """每日增量播种语义：同源重复行续期（不膨胀），异源记录不被覆盖。"""
        from app.threat_db import ThreatDB
        from app.url_utils import normalize_url
        db = ThreatDB(str(tmp_path / "seed.db"))

        url = "https://renew-test.example.com/pay"
        nu = normalize_url(url)
        first = db.seed_lines([url], source="openphish", validity_days=14)
        assert first == {"added": 1, "skipped_existing": 0, "invalid": 0}

        # 模拟时间流逝：把 expires_at/last_seen 拨回 20 天前（已过期状态）
        from datetime import timedelta
        from app.threat_db import _iso, _now
        stale = _iso(_now() - timedelta(days=20))
        with db._lock:
            db._conn.execute(
                "UPDATE threats SET expires_at = ?, last_seen = ? WHERE url_id = ?",
                (stale, stale, nu.url_id),
            )
            db._conn.commit()
        record = db.lookup(nu.url_id)
        assert record.is_expired is True  # 前置：确实已过期

        # 同源再播种 → 续期恢复可用，且不新增记录
        second = db.seed_lines([url], source="openphish", validity_days=14)
        assert second["added"] == 0
        assert second["skipped_existing"] == 1
        assert db.count() == 1
        record = db.lookup(nu.url_id)
        assert record.is_expired is False
        assert record.usable_as_malicious is True

        # 异源播种（VT 收录的同一 URL）：不覆盖 openphish 记录
        third = db.seed_lines([url], source="virustotal", validity_days=14)
        assert third["skipped_existing"] == 1
        kept = db.lookup(nu.url_id)
        assert kept.source == "openphish"  # 原记录未被异源覆盖
        db.close()


class TestTextInputExtraction:
    """V6-3：粘贴整条短信/邮件正文时，工作流要自己摘出链接并如实说明。"""

    SMS = (
        "【工商银行】您的账户出现异常，请立即登录 "
        "https://icbc-verify.top/login 核实，逾期将冻结账户。"
    )

    async def test_sms_text_reaches_report(self, db, settings):
        """整条短信以前会被 invalid_characters 挡回，现在应正常出报告。"""
        report = await analyze(
            self.SMS, "url", db=db, vt_provider=provider_for_mode("no_report"),
            settings=settings,
        )
        assert report.hostname == "icbc-verify.top"
        assert report.normalized_url.startswith("https://icbc-verify.top/login")
        assert report.verdict_status in (
            "suspicious", "inconclusive", "no_known_threat_found", "check_failed",
        )
        # 必须如实告知用户"只检测了摘出的那一条"，不能让人以为整段文本都被分析过
        assert any("自动提取链接" in n for n in report.notes), report.notes

    async def test_extraction_note_not_added_for_clean_url(self, db, settings):
        """干净链接不应出现提取说明（避免污染既有报告的 notes）。"""
        report = await analyze(
            "https://clean-website-example.org/", "url", db=db,
            vt_provider=provider_for_mode("clean"), settings=settings,
        )
        assert not any("自动提取链接" in n for n in report.notes)

    async def test_sms_without_link_still_rejected(self, db, settings):
        """没有链接的短信不做猜测，仍按输入非法处理。"""
        with pytest.raises(UrlValidationError):
            await analyze(
                "这是一条 普通通知，没有任何链接", "url", db=db,
                vt_provider=provider_for_mode("no_report"), settings=settings,
            )
