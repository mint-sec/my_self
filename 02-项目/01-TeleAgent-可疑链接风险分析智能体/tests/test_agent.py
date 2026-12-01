"""升级决策智能体测试：结构化决策、预算感知、失败回退红线。

V4-1 起覆盖两段式智能体的全部三个决策器：
- agent_escalation_decider（第一轮工具选择）
- agent_second_round_decider（二轮补充决策）
- agent_verdict_advisor（判定建议 + 硬约束否决）
"""

from __future__ import annotations

import json

import httpx
import pytest

from app.agent import (
    BudgetState,
    EscalationFacts,
    SecondRoundDecision,
    VerdictSuggestion,
    agent_escalation_decider,
    agent_second_round_decider,
    agent_verdict_advisor,
    parse_agent_json,
    rule_verdict_fallback,
    summarize_facts_from_evidence,
)
from testdata import FIXED_TEST_CASES


def _facts(**kwargs) -> EscalationFacts:
    base = dict(hostname="test.example.org")
    base.update(kwargs)
    return EscalationFacts(**base)


class TestParseAgentJson:
    def test_valid_json(self):
        d = parse_agent_json('{"decision":"urlscan","reason":"需要页面证据","confidence":0.8}')
        assert d is not None and d.decision == "urlscan"
        assert d.provider == "deepseek_agent"
        assert d.confidence == 0.8

    def test_escalate_alias_maps_to_both(self):
        # 旧决策词兼容：escalate → both
        d = parse_agent_json('{"decision":"escalate","reason":"需要复核","confidence":0.8}')
        assert d is not None and d.decision == "both"
        assert d.use_vt and d.use_urlscan

    def test_fenced_json(self):
        d = parse_agent_json('```json\n{"decision":"skip","reason":"被动信号干净","confidence":0.7}\n```')
        assert d is not None and d.decision == "skip"

    def test_json_with_surrounding_text(self):
        d = parse_agent_json('好的，我的决策如下：{"decision":"vt","reason":"r","confidence":0.9} 请参考。')
        assert d is not None and d.decision == "vt"

    def test_invalid_decision_rejected(self):
        assert parse_agent_json('{"decision":"maybe","reason":"r"}') is None

    def test_malformed_rejected(self):
        assert parse_agent_json("不是 JSON") is None
        assert parse_agent_json("") is None
        assert parse_agent_json('{"decision": 123}') is None

    def test_missing_reason_gets_fallback(self):
        d = parse_agent_json('{"decision":"escalate"}')
        assert d is not None and d.reason  # 有兜底理由


class TestAgentDecider:
    @pytest.mark.asyncio
    async def test_suspicious_facts_choose_urlscan_or_both(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            # 验证 prompt 含预算与信号摘要 + 可用工具
            user_msg = body["messages"][-1]["content"]
            assert "test.example.org" in user_msg
            assert "500" in user_msg  # VT 每日配额
            assert "urlscan" in user_msg  # 工具清单注入
            return httpx.Response(200, json={
                "choices": [{"message": {"content": json.dumps({
                    "decision": "both",
                    "reason": "存在仿冒信号且DNS拦截，需双源定性",
                    "confidence": 0.85,
                }, ensure_ascii=False)}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        facts = _facts(
            suspicious_signal_count=2, dns_blocked=True, domain_is_new=True,
        )
        decision = await agent_escalation_decider(
            facts=facts, budget=BudgetState(vt_calls_today=5), settings=settings,
            client=client,
        )
        await client.aclose()
        assert decision.decision == "both"
        assert decision.use_vt and decision.use_urlscan
        assert decision.provider == "deepseek_agent"
        assert decision.error is None

    @pytest.mark.asyncio
    async def test_clean_facts_skip(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": json.dumps({
                    "decision": "skip",
                    "reason": "被动信号全部干净且域名注册多年，信息增益低",
                    "confidence": 0.75,
                }, ensure_ascii=False)}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        facts = _facts(domain_age_years=12.0)
        decision = await agent_escalation_decider(
            facts=facts, budget=BudgetState(vt_calls_today=10), settings=settings,
            client=client,
        )
        await client.aclose()
        assert decision.decision == "skip"

    @pytest.mark.asyncio
    async def test_http_failure_falls_back_to_rule(self, settings):
        """回退红线：LLM 失败必须回退保守规则（全源复核），绝不抛异常。"""
        settings.deepseek_api_key = "test-key"
        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(lambda req: httpx.Response(503, json={})),
        )
        decision = await agent_escalation_decider(
            facts=_facts(), budget=BudgetState(), settings=settings, client=client,
        )
        await client.aclose()
        assert decision.provider == "rule_fallback"
        assert decision.decision == "both"  # 回退保守：全源复核

    @pytest.mark.asyncio
    async def test_garbage_output_falls_back(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": "我拒绝使用 JSON"}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        decision = await agent_escalation_decider(
            facts=_facts(), budget=BudgetState(), settings=settings, client=client,
        )
        await client.aclose()
        assert decision.provider == "rule_fallback"

    @pytest.mark.asyncio
    async def test_no_llm_key_falls_back(self, settings):
        decision = await agent_escalation_decider(
            facts=_facts(), budget=BudgetState(), settings=settings,
        )
        assert decision.provider == "rule_fallback"
        assert decision.decision == "both"
        assert "DEEPSEEK" in decision.error or "密钥" in decision.error

    @pytest.mark.asyncio
    async def test_no_available_tools_skips(self, settings):
        """两个源都不可用时决策为 skip（不浪费 agent 调用）。"""
        decision = await agent_escalation_decider(
            facts=_facts(), budget=BudgetState(), settings=settings,
            available_tools=(),
        )
        assert decision.decision == "skip"
        assert decision.error == "无可用外部源"

    @pytest.mark.asyncio
    async def test_single_tool_falls_back_to_that_tool(self, settings):
        """只有 urlscan 可用时，回退规则选 urlscan 而非 both。"""
        decision = await agent_escalation_decider(
            facts=_facts(), budget=BudgetState(), settings=settings,
            available_tools=("urlscan",),
        )
        assert decision.decision == "urlscan"
        assert decision.use_urlscan and not decision.use_vt


class TestFactsExtraction:
    def test_evidence_ids_to_facts(self):
        facts = summarize_facts_from_evidence("x.com", [
            "heur:brand-lookalike:paypal",
            "heur:tld",
            "cf:dns-blocked",
            "rdap:new-domain",
            "vt:clean-report",
            "heur:http",
        ])
        assert facts.suspicious_signal_count == 4  # brand+tld+dns+new
        assert facts.dns_blocked is True
        assert facts.domain_is_new is True
        assert facts.informational_count == 2  # clean-report + http

    def test_nxdomain_maps_to_nonexistent_flag(self):
        """B2：双 NXDOMAIN 证据提取为 dns_says_nonexistent（非可疑信号）。"""
        facts = summarize_facts_from_evidence("dead.org", ["cf:nxdomain"])
        assert facts.dns_says_nonexistent is True
        assert facts.suspicious_signal_count == 0  # NXDOMAIN 不是可疑信号

    def test_nxdomain_in_prompt_payload(self):
        facts = summarize_facts_from_evidence("dead.org", ["cf:nxdomain"])
        payload = facts.to_prompt_payload(BudgetState())
        assert payload["Tier2_被动信号"]["DNS显示域名可能不存在"] == "是"

    def test_db_hit_counts_as_malicious(self):
        facts = summarize_facts_from_evidence("x.com", ["db:hit"])
        assert facts.malicious_evidence_count == 1

    def test_budget_payload_structure(self):
        facts = _facts(suspicious_signal_count=1)
        payload = facts.to_prompt_payload(BudgetState(vt_calls_today=100, urlscan_calls_today=20))
        assert payload["预算状态"]["VT每日配额"] == 500
        assert payload["预算状态"]["当日已消耗VT调用"] == 100
        assert payload["预算状态"]["当日已消耗urlscan请求"] == 20
        assert payload["Tier2_被动信号"]["DNS拦截"] == "否"

    def test_quota_ratio(self):
        assert BudgetState(vt_calls_today=0).quota_usage_ratio == 0.0
        assert BudgetState(vt_calls_today=500).quota_usage_ratio == 1.0
        assert BudgetState(vt_calls_today=900).quota_usage_ratio == 1.0  # 封顶


# =====================================================================
# V4-1：二轮决策智能体
# =====================================================================


class TestSecondRoundDecider:
    def _client_returning(self, content: str) -> httpx.AsyncClient:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })
        return httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )

    @pytest.mark.asyncio
    async def test_query_other_parsed(self, settings):
        settings.deepseek_api_key = "test-key"
        client = self._client_returning(json.dumps({
            "action": "query_other",
            "reason": "VT无报告但带登录路径，urlscan页面证据可能定性",
            "confidence": 0.75,
        }, ensure_ascii=False))
        decision = await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(),
            first_round_summary={"VT状态": "no_report"},
            remaining_tools=("urlscan",), settings=settings, client=client,
        )
        await client.aclose()
        assert decision.action == "query_other"
        assert decision.query_other is True
        assert decision.provider == "deepseek_agent"
        assert decision.error is None

    @pytest.mark.asyncio
    async def test_conclude_parsed(self, settings):
        settings.deepseek_api_key = "test-key"
        client = self._client_returning(json.dumps({
            "action": "conclude", "reason": "信息已足够", "confidence": 0.8,
        }, ensure_ascii=False))
        decision = await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(),
            first_round_summary={},
            remaining_tools=("vt",), settings=settings, client=client,
        )
        await client.aclose()
        assert decision.action == "conclude" and not decision.query_other

    @pytest.mark.asyncio
    async def test_prompt_contains_first_round_summary(self, settings):
        """二轮 prompt 必须携带第一轮结果摘要、剩余源与修正后预算（多轮决策链核心）。"""
        settings.deepseek_api_key = "test-key"
        captured = {}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            captured["user_msg"] = body["messages"][-1]["content"]
            captured["system"] = body["messages"][0]["content"]
            return httpx.Response(200, json={
                "choices": [{"message": {"content": json.dumps({
                    "action": "conclude", "reason": "r", "confidence": 0.5,
                })}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(vt_calls_today=3),
            first_round_summary={
                "已查询的源": ["vt"], "VT状态": "no_report",
                "两源新增证据": ["vt:无记录占位"], "可疑信号总数": 0,
                "最近未知项": ["无记录≠安全"],
            },
            remaining_tools=("urlscan",), settings=settings, client=client,
        )
        await client.aclose()
        assert "二轮决策智能体" in captured["system"]
        assert "no_report" in captured["user_msg"]
        assert "urlscan" in captured["user_msg"]
        assert "无记录≠安全" in captured["user_msg"]

    @pytest.mark.asyncio
    async def test_no_remaining_tools_concludes_without_llm(self, settings):
        """无剩余源：直接 conclude（规则路径，不花 LLM 调用）。"""
        settings.deepseek_api_key = "test-key"  # 即使配置了密钥也不应被调用
        decision = await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(),
            first_round_summary={"已查询的源": ["vt", "urlscan"]},
            remaining_tools=(), settings=settings,
        )
        assert decision.action == "conclude"
        assert decision.provider == "rule_fallback"
        assert decision.error is None

    @pytest.mark.asyncio
    async def test_fallback_rules(self, settings):
        """回退保守规则：有可疑信号 → query_other；无可疑 → conclude。"""
        # 有可疑信号：宁可多查不漏检
        d = await agent_second_round_decider(
            facts=_facts(suspicious_signal_count=2), budget=BudgetState(),
            first_round_summary={}, remaining_tools=("urlscan",), settings=settings,
        )
        assert d.action == "query_other" and d.provider == "rule_fallback"
        # 无可疑信号：省配额收手
        d = await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(),
            first_round_summary={}, remaining_tools=("urlscan",), settings=settings,
        )
        assert d.action == "conclude" and d.provider == "rule_fallback"

    @pytest.mark.asyncio
    async def test_garbage_output_falls_back(self, settings):
        """非法输出 → 回退规则（红线）。"""
        settings.deepseek_api_key = "test-key"
        client = self._client_returning("我觉得应该再查一下别的")
        decision = await agent_second_round_decider(
            facts=_facts(suspicious_signal_count=1), budget=BudgetState(),
            first_round_summary={}, remaining_tools=("vt",),
            settings=settings, client=client,
        )
        await client.aclose()
        assert decision.provider == "rule_fallback"
        assert decision.action == "query_other"  # 有可疑信号 → 保守补查

    @pytest.mark.asyncio
    async def test_http_failure_falls_back(self, settings):
        settings.deepseek_api_key = "test-key"
        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(lambda req: httpx.Response(503, json={})),
        )
        decision = await agent_second_round_decider(
            facts=_facts(), budget=BudgetState(),
            first_round_summary={}, remaining_tools=("vt",),
            settings=settings, client=client,
        )
        await client.aclose()
        assert decision.provider == "rule_fallback"


# =====================================================================
# V4-1：判定建议智能体
# =====================================================================


class TestVerdictAdvisor:
    def _client_returning(self, content: str) -> httpx.AsyncClient:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })
        return httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )

    async def _advise(self, settings, content: str, **kwargs):
        client = self._client_returning(content)
        defaults = dict(
            hostname="test.example.org",
            evidence_summary=[{"id": "vt:clean-report", "category": "informational",
                               "title": "干净报告"}],
            unknowns=["未打开网页"],
            source_results={"vt": "ok", "urlscan": "skipped"},
            domain_memory={"count": 0, "last_verdict": "", "last_checked": "",
                           "verdict_counts": {}},
            has_suspicious=False,
            weak_authority=False,
            settings=settings,
        )
        defaults.update(kwargs)
        suggestion = await agent_verdict_advisor(client=client, **defaults)
        await client.aclose()
        return suggestion

    @pytest.mark.asyncio
    async def test_three_states_parsed(self, settings):
        settings.deepseek_api_key = "test-key"
        for verdict in ("suspicious", "inconclusive", "no_known_threat_found"):
            s = await self._advise(settings, json.dumps({
                "verdict": verdict, "reason": "测试理由" * 5, "confidence": 0.7,
            }, ensure_ascii=False))
            assert s.verdict == verdict
            assert s.provider == "deepseek_agent"
            assert s.error is None

    @pytest.mark.asyncio
    async def test_extreme_verdict_rejected(self, settings):
        """非法结论（五态之外的极端态）必须被解析层拒绝 → 回退。"""
        settings.deepseek_api_key = "test-key"
        s = await self._advise(settings, json.dumps({
            "verdict": "malicious_evidence", "reason": "越权判定", "confidence": 0.9,
        }, ensure_ascii=False))
        assert s.provider == "rule_fallback"
        assert s.error

    @pytest.mark.asyncio
    async def test_forbidden_phrase_rejected(self, settings):
        """违禁表述（绝对安全类）在解析层直接拒绝 → 回退。"""
        settings.deepseek_api_key = "test-key"
        s = await self._advise(settings, json.dumps({
            "verdict": "no_known_threat_found",
            "reason": "这个链接绝对安全放心点", "confidence": 0.9,
        }, ensure_ascii=False))
        assert s.provider == "rule_fallback"

    @pytest.mark.asyncio
    async def test_hard_constraint_veto(self, settings):
        """核心硬约束：存在可疑信号时禁止建议 no_known_threat_found → 否决回退。"""
        settings.deepseek_api_key = "test-key"
        s = await self._advise(
            settings,
            json.dumps({
                "verdict": "no_known_threat_found",
                "reason": "引擎没报警所以没威胁", "confidence": 0.95,
            }, ensure_ascii=False),
            has_suspicious=True,
        )
        assert s.provider == "rule_fallback"
        assert s.verdict == "suspicious"  # 回退规则：有可疑信号 → suspicious
        assert s.error and "硬约束" in s.error

    @pytest.mark.asyncio
    async def test_weak_authority_veto(self, settings):
        """B1 硬约束：弱引擎报警时同样禁止建议 no_known_threat_found →
        否决回退 inconclusive（已有引擎报警就不得说"未发现"，诚实性红线）。"""
        settings.deepseek_api_key = "test-key"
        s = await self._advise(
            settings,
            json.dumps({
                "verdict": "no_known_threat_found",
                "reason": "只有 1 个小引擎报警可以忽略，没有发现威胁",
                "confidence": 0.9,
            }, ensure_ascii=False),
            has_suspicious=False,
            weak_authority=True,
        )
        assert s.provider == "rule_fallback"
        assert s.verdict == "inconclusive"  # 回退规则：弱证据 → inconclusive
        assert s.error and "硬约束" in s.error

    @pytest.mark.asyncio
    async def test_weak_authority_allows_inconclusive_suggestion(self, settings):
        """弱证据场景 agent 建议 inconclusive/suspicious 均可被正常采纳。"""
        settings.deepseek_api_key = "test-key"
        for verdict in ("inconclusive", "suspicious"):
            s = await self._advise(
                settings,
                json.dumps({
                    "verdict": verdict, "reason": "弱引擎报警证据不足" * 4,
                    "confidence": 0.7,
                }, ensure_ascii=False),
                weak_authority=True,
            )
            assert s.verdict == verdict and s.provider == "deepseek_agent"

    @pytest.mark.asyncio
    async def test_no_key_falls_back(self, settings):
        s = await agent_verdict_advisor(
            hostname="x.org", evidence_summary=[], unknowns=[],
            source_results={}, domain_memory=None,
            has_suspicious=False, weak_authority=False, settings=settings,
        )
        assert s.provider == "rule_fallback"
        assert "DEEPSEEK" in (s.error or "")

    @pytest.mark.asyncio
    async def test_http_failure_falls_back(self, settings):
        settings.deepseek_api_key = "test-key"
        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(lambda req: httpx.Response(500, json={})),
        )
        s = await agent_verdict_advisor(
            hostname="x.org", evidence_summary=[], unknowns=[],
            source_results={}, domain_memory=None,
            has_suspicious=False, weak_authority=False,
            settings=settings, client=client,
        )
        await client.aclose()
        assert s.provider == "rule_fallback"

    @pytest.mark.asyncio
    async def test_domain_memory_in_prompt(self, settings):
        """域名历史记忆必须注入判定上下文（V4-5 反哺）。"""
        settings.deepseek_api_key = "test-key"
        captured = {}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read().decode("utf-8"))
            captured["user_msg"] = body["messages"][-1]["content"]
            return httpx.Response(200, json={
                "choices": [{"message": {"content": json.dumps({
                    "verdict": "inconclusive", "reason": "r" * 30, "confidence": 0.5,
                })}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        await agent_verdict_advisor(
            hostname="repeat-offender.example",
            evidence_summary=[], unknowns=[],
            source_results={"vt": "no_report"},
            domain_memory={"count": 3, "last_verdict": "suspicious",
                           "last_checked": "2026-10-20", "verdict_counts": {"suspicious": 3}},
            has_suspicious=True, weak_authority=False,
            settings=settings, client=client,
        )
        await client.aclose()
        assert "repeat-offender.example" in captured["user_msg"]
        assert "suspicious" in captured["user_msg"]  # 历史结论可见
        assert "3" in captured["user_msg"]  # 历史次数可见

    def test_rule_fallback_matches_v3_logic(self):
        """回退规则必须与 V3 硬编码判定逻辑一致（可靠性红线）。"""
        # 有可疑 → suspicious
        s = rule_verdict_fallback(has_suspicious=True, weak_authority=False)
        assert s.verdict == "suspicious"
        # 弱证据 + 无可疑 → inconclusive
        s = rule_verdict_fallback(has_suspicious=False, weak_authority=True)
        assert s.verdict == "inconclusive"
        # 干净 → no_known_threat_found（理由必须保留不确定性）
        s = rule_verdict_fallback(has_suspicious=False, weak_authority=False)
        assert s.verdict == "no_known_threat_found"
        assert "不等于安全" in s.reason or "未知" in s.reason
        # 可疑优先于弱证据
        s = rule_verdict_fallback(has_suspicious=True, weak_authority=True)
        assert s.verdict == "suspicious"


class TestAgentIntegration:
    """agent 决策在完整工作流中的集成行为（无 LLM 密钥 → 全部走回退）。"""

    async def test_fallback_decision_recorded_in_trace(self, db, settings):
        from app.workflow import analyze
        from testdata import provider_for_mode

        provider = provider_for_mode("clean")
        report = await analyze(
            "https://unknown-clean-site.org/", "url", db=db,
            vt_provider=provider, settings=settings,
        )
        # 回退决策应出现在 trace 与 notes
        escalation_steps = [t for t in report.trace if t.stage == "escalation_decision"]
        assert escalation_steps, "缺少升级决策 trace"
        assert escalation_steps[0].actor == "workflow"  # 回退时 actor 是 workflow
        assert any("升级决策" in n for n in report.notes)
        # 回退规则：escalate → VT 被调用
        assert provider.calls == 1

    async def test_trace_present_for_all_fixed_cases(self, db, settings):
        from app.workflow import analyze
        from testdata import (
            CF_MODES, FIXED_TEST_CASES, RDAP_MODES,
            passive_provider_for, provider_for_mode,
        )
        from app.url_utils import normalize_url

        for case in FIXED_TEST_CASES:
            url = case["url"]
            if case.get("seed_db"):
                nu = normalize_url(url)
                db.upsert(nu.url_id, nu.normalized_url, nu.hostname,
                          source="openphish", validity_days=14.0)
            provider = provider_for_mode(case["vt_mode"])
            cf = passive_provider_for(case.get("cf_mode"), CF_MODES)
            rdap = passive_provider_for(case.get("rdap_mode"), RDAP_MODES)
            report = await analyze(
                url, "url", db=db, vt_provider=provider, settings=settings,
                cf_provider=cf, rdap_provider=rdap,
            )
            assert report.trace, f"[{case['name']}] 报告缺少 trace"
            assert report.trace[0].stage == "tier1_local"
            # trace 内容禁止绝对安全表述（纳入诚实性扫描范围）
            trace_text = json.dumps(
                [t.model_dump() for t in report.trace], ensure_ascii=False
            )
            for phrase in ("绝对安全", "完全安全", "100%安全", "保证安全"):
                assert phrase not in trace_text, (
                    f"[{case['name']}] trace 中出现违禁表述：{phrase}"
                )
