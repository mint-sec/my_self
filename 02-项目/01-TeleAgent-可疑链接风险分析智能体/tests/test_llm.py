"""LLM 解释器测试：结构化 JSON 输出、分级告警、失败降级、模板兜底。"""

from __future__ import annotations

import json

import httpx
import pytest

from app.llm import (
    build_template_explanation,
    generate_explanation,
    template_explanation,
)
from app.schemas import Explanation
from testdata import FIXED_TEST_CASES


def _sample_evidence() -> list:
    from app.schemas import Evidence
    return [
        Evidence(
            id="heur:brand-lookalike:paypal",
            category="suspicious_signal",
            source="heuristics:brand_table",
            title="包含 PayPal 相关字样，但域名不属于其官方域名",
            detail="主机名中的 paypa1 与品牌字样高度相似。",
            observed="paypa1-secure-login.top",
        ),
        Evidence(
            id="vt:clean-report",
            category="informational",
            source="virustotal",
            title="VirusTotal：0/80 引擎报警",
            detail="历史扫描快照未发现已知恶意特征。",
        ),
    ]


def _mock_llm_json(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False)


class TestDeepSeekStructuredPath:
    @pytest.mark.asyncio
    async def test_success_parses_structured_json(self, settings):
        settings.deepseek_api_key = "test-key"
        captured: dict = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["path"] = request.url.path
            captured["auth"] = request.headers["authorization"]
            body = json.loads(request.read().decode("utf-8"))
            captured["body"] = body
            return httpx.Response(200, json={
                "choices": [{
                    "message": {"content": _mock_llm_json({
                        "headline": "这个域名在仿冒 PayPal",
                        "warning": "⚠ 先别打开：域名仿冒 PayPal 官方网站",
                        "risks": ["paypa1 是数字 1 冒充字母 l", "不属于官方域名体系"],
                        "what_if_clicked": "可能看到仿冒登录框，输入的凭据会发给搭建者。",
                        "remediation": ["手动输入官方网址访问 PayPal"],
                        "summary": "这是由模型生成的、基于证据的分级告警摘要。",
                    })}
                }]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        explanation, llm_error = await generate_explanation(
            settings=settings,
            verdict_label="存在可疑信号",
            risk_level="medium",
            hostname="paypa1-secure-login.top",
            evidence=_sample_evidence(),
            unknowns=["短链接的最终目标未知"],
            actions=["不要输入密码"],
            client=client,
        )
        await client.aclose()

        assert llm_error is None
        assert explanation.provider == "deepseek"
        assert "模型生成" in explanation.text
        assert explanation.headline == "这个域名在仿冒 PayPal"
        assert explanation.warning and "先别打开" in explanation.warning
        assert len(explanation.risks) == 2
        assert explanation.what_if_clicked
        assert explanation.remediation
        # 请求侧：JSON 模式 + few-shot + 授权头
        assert captured["path"] == "/chat/completions"
        assert captured["auth"] == "Bearer test-key"
        assert captured["body"]["response_format"] == {"type": "json_object"}
        assert captured["body"]["temperature"] == 0.6
        assert len(captured["body"]["messages"]) >= 5  # system + 3组fewshot + user

    @pytest.mark.asyncio
    async def test_json_fence_tolerated(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            content = "好的，以下是分析结果：\n```json\n" + _mock_llm_json({
                "summary": "带围栏的摘要内容。",
                "headline": "有围栏的标题",
            }) + "\n```"
            return httpx.Response(200, json={
                "choices": [{"message": {"content": content}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        explanation, llm_error = await generate_explanation(
            settings=settings, verdict_label="存在可疑信号", risk_level="medium",
            hostname="x.example.com", evidence=_sample_evidence(),
            unknowns=[], actions=[], client=client,
        )
        await client.aclose()
        assert llm_error is None
        assert explanation.provider == "deepseek"
        assert explanation.headline == "有围栏的标题"

    @pytest.mark.asyncio
    async def test_malformed_json_falls_back_to_template(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": "这不是 JSON 格式的输出"}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        explanation, llm_error = await generate_explanation(
            settings=settings, verdict_label="存在可疑信号", risk_level="medium",
            hostname="x.example.com", evidence=_sample_evidence(),
            unknowns=[], actions=[], client=client,
        )
        await client.aclose()
        assert explanation.provider == "template"
        assert "无法解析为 JSON" in (explanation.note or "")
        assert llm_error

    @pytest.mark.asyncio
    async def test_absolute_safety_in_warning_is_stripped(self, settings):
        """诚实性硬约束：LLM 输出的违禁表述必须被剥离。"""
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": _mock_llm_json({
                    "summary": "未发现已知威胁的摘要。",
                    "headline": "标题",
                    "warning": "这个网站完全安全，放心访问",
                })}}]
            })

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        explanation, _ = await generate_explanation(
            settings=settings, verdict_label="当前未发现已知威胁", risk_level="low",
            hostname="x.example.com", evidence=[], unknowns=[], actions=[],
            client=client,
        )
        await client.aclose()
        assert explanation.provider == "deepseek"
        assert explanation.warning is None  # 违禁警示被剥离

    @pytest.mark.asyncio
    async def test_http_error_falls_back_to_template(self, settings):
        settings.deepseek_api_key = "test-key"
        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(lambda req: httpx.Response(500, json={})),
        )
        explanation, llm_error = await generate_explanation(
            settings=settings, verdict_label="存在可疑信号", risk_level="medium",
            hostname="x.example.com", evidence=_sample_evidence(),
            unknowns=[], actions=[], client=client,
        )
        await client.aclose()
        assert explanation.provider == "template"
        assert "HTTP 500" in (explanation.note or "")
        assert llm_error is not None

    @pytest.mark.asyncio
    async def test_timeout_falls_back_to_template(self, settings):
        settings.deepseek_api_key = "test-key"

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        client = httpx.AsyncClient(
            base_url="https://api.deepseek.com",
            transport=httpx.MockTransport(handler),
        )
        explanation, llm_error = await generate_explanation(
            settings=settings, verdict_label="存在可疑信号", risk_level="medium",
            hostname="x.example.com", evidence=_sample_evidence(),
            unknowns=[], actions=[], client=client,
        )
        await client.aclose()
        assert explanation.provider == "template"
        assert "ReadTimeout" in (explanation.note or "")
        assert "ReadTimeout" in llm_error

    @pytest.mark.asyncio
    async def test_no_key_uses_template_without_client(self, settings):
        explanation, llm_error = await generate_explanation(
            settings=settings,
            verdict_label="当前未发现已知威胁",
            risk_level="low",
            hostname="www.baidu.com",
            evidence=[],
            unknowns=["页面真实内容未知"],
            actions=["保持谨慎"],
        )
        assert explanation.provider == "template"
        assert "未配置" in (explanation.note or "")
        assert llm_error is None


class TestTemplateGrading:
    """模板路径的分级告警字段。"""

    def test_malicious_gets_imperative_warning(self):
        exp = build_template_explanation(
            "发现可信恶意证据", "oopz.live", _sample_evidence(), []
        )
        assert isinstance(exp, Explanation)
        assert exp.warning and "不要打开" in exp.warning
        assert exp.headline and "恶意" in exp.headline
        assert exp.risks
        assert exp.what_if_clicked
        assert exp.remediation
        assert exp.text  # 兼容字段仍在

    def test_suspicious_gets_strong_but_hedged_warning(self):
        exp = build_template_explanation(
            "存在可疑信号", "paypa1-secure-login.top", _sample_evidence(), []
        )
        assert exp.warning and "先别打开" in exp.warning
        assert exp.risks
        assert "核实" in exp.what_if_clicked or "仿冒" in exp.what_if_clicked

    def test_no_known_threat_has_no_warning(self):
        exp = build_template_explanation(
            "当前未发现已知威胁", "www.baidu.com", [], ["页面真实内容未知"]
        )
        assert exp.warning is None
        assert exp.risks == []
        assert exp.what_if_clicked is None
        assert "并不等于安全" in exp.headline

    def test_inconclusive_and_failed_have_no_warning(self):
        for label in ("证据不足或来源冲突", "检测未能完成"):
            exp = build_template_explanation(label, "x.com", [], [])
            assert exp.warning is None
            assert exp.text

    def test_warning_never_contains_absolute_safety(self):
        for label in ("发现可信恶意证据", "存在可疑信号", "当前未发现已知威胁",
                      "证据不足或来源冲突", "检测未能完成"):
            exp = build_template_explanation(label, "x.com", _sample_evidence(), [])
            full = json.dumps(exp.model_dump(), ensure_ascii=False)
            for phrase in ("绝对安全", "完全安全", "100%安全", "保证安全"):
                assert phrase not in full, f"[{label}] 出现违禁表述 {phrase}"


class TestTemplateQuality:
    @pytest.mark.parametrize("label", [
        "发现可信恶意证据",
        "存在可疑信号",
        "当前未发现已知威胁",
        "证据不足或来源冲突",
        "检测未能完成",
    ])
    def test_every_verdict_has_template(self, label):
        text = template_explanation(label, "example.com", _sample_evidence(), ["未知项"])
        assert len(text) >= 60

    def test_no_known_template_contains_caveat(self):
        text = template_explanation(
            "当前未发现已知威胁", "www.baidu.com", [], ["页面真实内容未知"]
        )
        assert "不等于" in text or "不代表" in text

    def test_template_for_all_fixed_cases(self):
        from app.schemas import VERDICT_LABELS
        for case in FIXED_TEST_CASES:
            label = VERDICT_LABELS[case["expected"]]
            text = template_explanation(label, "example.com", _sample_evidence(), [])
            assert text  # 每种预期判定都有可用的模板解释
