"""升级决策智能体（Escalation Agent）+ 判定建议智能体（Verdict Advisor）。

职责（V4 起为两段式智能体）：
1. 工具选择决策（第 1 轮）：Tier 1/2 证据收集完毕后，自主决定
   调用 vt / urlscan / both / skip；
2. 二轮补充决策（第 2 轮，灰色地带）：第一轮结果回来后若证据仍模糊，
   agent 看到"第一轮查到了什么"再决定是否补查另一源——这是真正的
   多轮决策链（最多两轮，步数有上限）；
3. 判定建议（灰色地带）：中间三态（suspicious / inconclusive /
   no_known_threat_found）的选择交给 agent 建议，但受硬规则否决：
   - 存在恶意证据 → 必须 malicious_evidence（一票否决，agent 无权改）
   - 被选源全部失败且无可疑信号 → 必须 check_failed
   - agent 输出非法/超时/解析失败 → 回退规则判定
   - 存在可疑信号时 agent 不得建议 no_known_threat_found

设计原则（对应长期 MVP 第 2 节"先可靠工作流，再自主决策"）：
1. 硬规则优先：白名单快速通道、本地可信命中、域名不存在等无歧义情形
   不交给 agent；
2. 结构化决策而非自由 ReAct：每轮输出 JSON（决策 + 理由 + 置信度），
   两轮为上限——决策空间小而清晰，无限循环徒增成本与风险；
3. 失败即回退：任何一步失败都回退到确定性规则，可靠性不降级（红线）；
4. 预算感知：当日 VT/urlscan 调用计数随决策输入；
5. 域名记忆（V4-5）：同域名历史检测结论注入决策上下文。

诚实性约束：agent 不得把链接定性为恶意（恶意必须由客观证据锚定），
不得在理由中出现"绝对安全"类表述（违禁词双层校验）。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)

# VT 免费配额（写死为常量供提示词使用；实际消耗计数来自调用侧传入）
VT_DAILY_QUOTA = 500

# 合法的工具选择决策
VALID_DECISIONS = ("vt", "urlscan", "both", "skip")

# 兼容别名（旧决策词归一到新决策空间）
_DECISION_ALIASES = {"escalate": "both", "skip": "skip"}

_SYSTEM_PROMPT = """你是一个安全检测工作流中的"升级决策智能体"（工具选择）。

背景：系统正在检测一条用户提交的链接。到目前为止已完成：
- Tier 1：本地威胁库查询 + 域名特征信号分析（免费）
- Tier 2：被动权威信号（Cloudflare 安全 DNS 拦截、RDAP 域名注册年龄）（免费）

现在你可以选择调用两个外部权威源做复核（都消耗免费配额，且各有盲区）：

【vt = VirusTotal】URL 级历史信誉（几十个引擎投票）。
- 适合：需要权威"这个链接是否在黑名单"结论；老站/常见 URL 命中率高。
- 盲区：新钓鱼站可能没人提交过（无报告）；只是历史快照，看不到页面内容。
- 配额：每日 500 次、每分钟 4 次。

【urlscan = urlscan.io】页面级证据（真实渲染过页面的扫描记录）。
- 适合：需要看"页面长什么样"的证据——截图、最终落地页（重定向链）、
  页面级引擎结论。对伪装成登录页/假人机验证/诱导输入类的钓鱼特别有价值，
  因为这类威胁必须看到页面才能发现。
- 盲区：没人扫描过的 URL 无记录（覆盖率低于 VT）；记录有时效（约 90 天）。
- 配额：查询配额较宽松，但 result 详情每次占 2 个请求。

【both】两个都查（证据最全，消耗最多）。
【skip】都不查（被动信号已足够下结论，或信息增益低不值得花配额）。

【决策标准】
- DNS 显示域名可能不存在（双 NXDOMAIN）时，外部权威源大概率无记录，
  信息增益极低 → 倾向 skip（若注册局信号也确认不存在，系统会硬规则拦截）；
- 已有可疑信号（仿冒/同形异义/DNS 拦截/新域名）+ 需要页面级证据定性
  （如登录路径、验证码路径、支付词汇）→ urlscan 或 both；
- 域名完全陌生且无任何信号，需要权威信誉定论 → vt 或 both；
- 两个源的结论可能互相印证（都报警）或互补（一个有报告一个没有）
  → 证据冲突风险高时选 both；
- 所有被动信号都干净（DNS 未拦截 + 域名注册多年）且无任何可疑信号
  → skip（VT/urlscan 大概率也无记录，信息增益低）；
- 当日配额已消耗大半（>80%）→ 倾向更节省的选择。

【输出格式：严格 JSON，无多余文字】
{
  "decision": "vt" 或 "urlscan" 或 "both" 或 "skip",
  "reason": "一句话中文理由（20~50字，面向用户展示，解释为什么选这个工具组合）",
  "confidence": 0到1的小数
}

【禁止】不要判定链接是否恶意（那是后续权威检测的事），你只决策调用哪些工具。"""

_MAX_REASON_LEN = 120
_FALLBACK_REASONS = {
    "vt": "决策智能体不可用，按保守规则调用 VirusTotal 复核",
    "urlscan": "决策智能体不可用，按保守规则调用 urlscan 复核",
    "both": "决策智能体不可用，按保守规则同时调用两个权威源复核",
    "skip": "决策智能体不可用，按保守规则调用权威源复核",
}


@dataclass
class AgentDecision:
    """一次工具选择决策的结构化结果。"""

    decision: str  # "vt" | "urlscan" | "both" | "skip"
    reason: str
    confidence: float
    provider: str  # "deepseek_agent" | "rule_fallback"
    raw_output: str | None = None
    error: str | None = None  # 非空表示 LLM 失败、已回退规则

    @property
    def use_vt(self) -> bool:
        return self.decision in ("vt", "both")

    @property
    def use_urlscan(self) -> bool:
        return self.decision in ("urlscan", "both")

    @property
    def escalate(self) -> bool:
        """兼容旧语义：是否升级到任意外部源。"""
        return self.decision != "skip"


@dataclass
class BudgetState:
    """预算状态：当日两个权威源的实际调用计数（由 Provider 侧统计传入）。"""

    vt_calls_today: int = 0
    daily_quota: int = VT_DAILY_QUOTA
    urlscan_calls_today: int = 0

    @property
    def quota_usage_ratio(self) -> float:
        if self.daily_quota <= 0:
            return 1.0
        return min(1.0, self.vt_calls_today / self.daily_quota)


@dataclass
class EscalationFacts:
    """给 agent 的证据摘要（从工作流收集）。"""

    hostname: str
    tier2_evidence_ids: list[str] = field(default_factory=list)
    suspicious_signal_count: int = 0
    malicious_evidence_count: int = 0
    informational_count: int = 0
    unknown_count: int = 0
    dns_blocked: bool = False
    domain_is_new: bool = False
    domain_age_years: float | None = None
    dns_says_nonexistent: bool = False  # 双 DNS NXDOMAIN（注册局信号缺失时仍提示 agent）
    unknown_notes: list[str] = field(default_factory=list)

    def to_prompt_payload(self, budget: BudgetState) -> dict[str, Any]:
        return {
            "主机名": self.hostname,
            "Tier1_本地信号": {
                "可疑信号数": self.suspicious_signal_count,
                "恶意证据数": self.malicious_evidence_count,
                "参考信息数": self.informational_count,
                "未知项数": self.unknown_count,
            },
            "Tier2_被动信号": {
                "DNS拦截": "是" if self.dns_blocked else "否",
                "域名新注册": "是" if self.domain_is_new else "否",
                "域名年龄年": self.domain_age_years,
                "DNS显示域名可能不存在": "是" if self.dns_says_nonexistent else "否",
                "信号条目": self.tier2_evidence_ids,
            },
            "不确定项": self.unknown_notes[:5],
            "预算状态": {
                "当日已消耗VT调用": budget.vt_calls_today,
                "VT每日配额": budget.daily_quota,
                "VT配额剩余比例": round(1 - budget.quota_usage_ratio, 2),
                "当日已消耗urlscan请求": budget.urlscan_calls_today,
            },
        }


def parse_agent_json(raw: str) -> AgentDecision | None:
    """解析 agent 输出（容忍围栏/前后杂文）。返回 None 表示解析失败。"""
    if not raw:
        return None
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        s, e = text.find("{"), text.rfind("}")
        if s == -1 or e <= s:
            return None
        text = text[s:e + 1]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    decision = str(data.get("decision", "")).strip().lower()
    decision = _DECISION_ALIASES.get(decision, decision)
    if decision not in VALID_DECISIONS:
        return None
    reason = str(data.get("reason", "")).strip()[:_MAX_REASON_LEN]
    if not reason:
        reason = _FALLBACK_REASONS[decision]
    try:
        confidence = float(data.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    return AgentDecision(
        decision=decision, reason=reason, confidence=confidence,
        provider="deepseek_agent", raw_output=raw[:300],
    )


async def agent_escalation_decider(
    facts: EscalationFacts,
    budget: BudgetState,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
    available_tools: tuple[str, ...] = ("vt", "urlscan"),
) -> AgentDecision:
    """LLM 工具选择决策器：失败任何一步都回退规则决策（可靠性红线）。"""

    def _fallback(error: str) -> AgentDecision:
        # 规则回退保守策略：可用源全上（不漏检优先于省配额）；都不可用则 skip
        if not available_tools:
            rule_decision = "skip"
        elif len(available_tools) == 1:
            rule_decision = available_tools[0]
        else:
            rule_decision = "both"
        return AgentDecision(
            decision=rule_decision,
            reason=_FALLBACK_REASONS.get(
                rule_decision, "决策智能体不可用，按保守规则处理"
            ),
            confidence=0.5,
            provider="rule_fallback",
            error=error,
        )

    if not available_tools:
        return AgentDecision(
            decision="skip",
            reason="两个权威源密钥均未配置，无法升级检测",
            confidence=0.5,
            provider="rule_fallback",
            error="无可用外部源",
        )

    if not settings.deepseek_configured:
        return _fallback("未配置 DEEPSEEK_API_KEY")

    tools_note = {
        "vt": "VirusTotal（可用）",
        "urlscan": "urlscan.io（可用）",
    }
    unavailable = [t for t in ("vt", "urlscan") if t not in available_tools]
    if unavailable:
        tools_note[unavailable[0]] = f"{unavailable[0]}（本次不可用：密钥未配置，勿选）"

    user_prompt = (
        "当前检测上下文与预算状态如下，请给出升级决策 JSON：\n"
        + json.dumps(facts.to_prompt_payload(budget), ensure_ascii=False, indent=1)
        + "\n本次可用工具：" + "、".join(tools_note.values())
    )

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(
            base_url=settings.deepseek_base_url,
            timeout=httpx.Timeout(15.0),
        )
    try:
        resp = await client.post(
            "/chat/completions",
            headers={"Authorization": f"Bearer {settings.deepseek_api_key}"},
            json={
                "model": settings.deepseek_model,
                "messages": [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 300,
                "stream": False,
                "response_format": {"type": "json_object"},
            },
        )
        if resp.status_code != 200:
            logger.warning("决策智能体 HTTP %s，回退规则", resp.status_code)
            return _fallback(f"DeepSeek HTTP {resp.status_code}")
        data: dict[str, Any] = resp.json()
        raw = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        decision = parse_agent_json((raw or "").strip())
        if decision is None:
            logger.warning("决策智能体输出无法解析，回退规则")
            return _fallback("输出无法解析为决策 JSON")
        return decision
    except Exception as exc:
        logger.warning("决策智能体异常: %s，回退规则", exc)
        return _fallback(f"{type(exc).__name__}")
    finally:
        if own_client:
            await client.aclose()


def summarize_facts_from_evidence(hostname: str, evidence_ids: list[str]) -> EscalationFacts:
    """从证据 ID 列表构造决策事实（轻量提取，不解析 Evidence 对象本体）。"""
    facts = EscalationFacts(hostname=hostname)
    for eid in evidence_ids:
        if eid.startswith("cf:dns-blocked"):
            facts.dns_blocked = True
            facts.suspicious_signal_count += 1
        elif eid == "cf:nxdomain":
            # 双 DNS NXDOMAIN：域名可能不存在（注册局确认时走硬规则，
            # 注册局信号缺失时至少让 agent 知道，避免死链浪费配额）
            facts.dns_says_nonexistent = True
        elif eid == "rdap:new-domain":
            facts.domain_is_new = True
            facts.suspicious_signal_count += 1
        elif eid.startswith("heur:brand-lookalike") or eid == "heur:idn-homoglyph" \
                or eid == "heur:tld" or eid == "heur:ip-host" or eid == "heur:userinfo" \
                or eid == "heur:deep-subdomains" or eid == "heur:many-hyphens" \
                or eid == "heur:punycode-undecodable":
            facts.suspicious_signal_count += 1
        elif eid.startswith("db:hit"):
            facts.malicious_evidence_count += 1
        else:
            facts.informational_count += 1
    return facts


# =====================================================================
# 第二轮决策：灰色地带补充查询决策（V4-1）
# =====================================================================

_SECOND_ROUND_PROMPT = """你是一个安全检测工作流中的"二轮决策智能体"。

背景：第一轮已经查询了部分外部权威源，结果回来了，但证据仍处于灰色地带
（不足以明确定性）。现在你要决定：是否值得补查另一个还没查过的源，
还是就此收手进入判定环节。

【可选行动】
- query_other：补查尚未查询的另一个权威源（说明里会告诉你还剩哪个可用）
  * 判断依据：第一轮结果的模糊点恰好是另一源的强项。
    例如 VT 无报告但链接带登录/验证路径 → urlscan 的页面级证据（截图、
    假人机验证识别）可能提供关键定性证据；
    例如 urlscan 无扫描记录但域名可疑 → VT 的 URL 级历史信誉可能命中。
- conclude：就此收手。第一轮信息已足够支撑灰色地带判定，
  或者剩余源大概率也查不出东西（如新钓鱼站两边都可能没记录），
  或者当日配额紧张。

【输出格式：严格 JSON，无多余文字】
{
  "action": "query_other" 或 "conclude",
  "reason": "一句话中文理由（20~60字，面向用户展示）",
  "confidence": 0到1的小数
}

【禁止】不要判定链接是否恶意，你只决策要不要再查一步。"""


@dataclass
class SecondRoundDecision:
    """二轮补充决策的结构化结果。"""

    action: str  # "query_other" | "conclude"
    reason: str
    confidence: float
    provider: str  # "deepseek_agent" | "rule_fallback"
    error: str | None = None

    @property
    def query_other(self) -> bool:
        return self.action == "query_other"


def _parse_second_round(raw: str) -> SecondRoundDecision | None:
    if not raw:
        return None
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        s, e = text.find("{"), text.rfind("}")
        if s == -1 or e <= s:
            return None
        text = text[s:e + 1]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    action = str(data.get("action", "")).strip().lower()
    if action not in ("query_other", "conclude"):
        return None
    reason = str(data.get("reason", "")).strip()[:_MAX_REASON_LEN] or "二轮权衡后决定收手"
    try:
        confidence = max(0.0, min(1.0, float(data.get("confidence", 0.5))))
    except (TypeError, ValueError):
        confidence = 0.5
    return SecondRoundDecision(
        action=action, reason=reason, confidence=confidence, provider="deepseek_agent"
    )


async def agent_second_round_decider(
    facts: EscalationFacts,
    budget: BudgetState,
    first_round_summary: dict[str, Any],
    remaining_tools: tuple[str, ...],
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> SecondRoundDecision:
    """二轮决策器：灰色地带是否补查另一源。失败回退规则（红线）。

    回退规则（保守）：无剩余工具 → conclude；有剩余工具且存在可疑信号
    → query_other（宁可多查不漏检）；无可疑信号 → conclude（省配额）。
    """

    def _fallback(error: str) -> SecondRoundDecision:
        if not remaining_tools:
            action = "conclude"
            reason = "无剩余可查源，进入判定"
        elif facts.suspicious_signal_count > 0:
            action = "query_other"
            reason = "智能体不可用，按保守规则补查剩余源（存在可疑信号）"
        else:
            action = "conclude"
            reason = "智能体不可用，按保守规则收手（无可疑信号）"
        return SecondRoundDecision(
            action=action, reason=reason, confidence=0.5,
            provider="rule_fallback", error=error,
        )

    if not remaining_tools:
        return SecondRoundDecision(
            action="conclude", reason="两个源都已查询，进入判定",
            confidence=1.0, provider="rule_fallback", error=None,
        )
    if not settings.deepseek_configured:
        return _fallback("未配置 DEEPSEEK_API_KEY")

    payload = {
        **facts.to_prompt_payload(budget),
        "第一轮结果": first_round_summary,
        "尚未查询的源": list(remaining_tools),
    }
    user_prompt = (
        "第一轮检测已完成但证据处于灰色地带，请给出二轮决策 JSON：\n"
        + json.dumps(payload, ensure_ascii=False, indent=1)
    )

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(
            base_url=settings.deepseek_base_url, timeout=httpx.Timeout(15.0)
        )
    try:
        resp = await client.post(
            "/chat/completions",
            headers={"Authorization": f"Bearer {settings.deepseek_api_key}"},
            json={
                "model": settings.deepseek_model,
                "messages": [
                    {"role": "system", "content": _SECOND_ROUND_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 300,
                "stream": False,
                "response_format": {"type": "json_object"},
            },
        )
        if resp.status_code != 200:
            return _fallback(f"DeepSeek HTTP {resp.status_code}")
        data: dict[str, Any] = resp.json()
        raw = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        decision = _parse_second_round((raw or "").strip())
        if decision is None:
            return _fallback("输出无法解析为二轮决策 JSON")
        return decision
    except Exception as exc:
        return _fallback(f"{type(exc).__name__}")
    finally:
        if own_client:
            await client.aclose()


# =====================================================================
# 判定建议智能体（Verdict Advisor，V4-1）
# =====================================================================

_MIDDLE_VERDICTS = ("suspicious", "inconclusive", "no_known_threat_found")

_VERDICT_PROMPT = """你是一个安全检测工作流中的"判定建议智能体"。

背景：所有检测已完成，客观证据都在下面。两个极端结论不归你管：
- 只要存在恶意证据（本地库命中 / 主流引擎标记 / 页面级引擎确认），
  系统会直接判 malicious_evidence，你的建议会被硬规则否决；
- 只要被查询的权威源全部失败且无可疑信号，系统直接判 check_failed。

你负责的是**中间三态**的权衡判断：
- suspicious（存在可疑信号）：证据里有仿冒/同形异义/DNS拦截/新域名等信号，
  或权威源给出可疑级结论；
- inconclusive（证据不足）：证据互相矛盾、太弱或缺失关键面（如两个源都没记录），
  无法倾向任何方向；
- no_known_threat_found（当前未发现已知威胁）：各源查询完成且干净、
  无可疑信号——但理由里**必须**保留不确定性（未实际打开网页、
  "未发现已知威胁"不等于安全）。

【硬性约束】
1. 若证据中存在可疑信号，你不能建议 no_known_threat_found；
2. 若存在弱引擎报警（极少数非主流引擎标记但未达可疑阈值），
   你也不能建议 no_known_threat_found——已经有引擎报警就不得说“未发现”，
   只能权衡 suspicious 或 inconclusive；
3. 理由中禁止出现“绝对安全/完全安全/100%安全/保证安全”类表述；
4. 只依据给出的证据判断，不得引入外部猜测。

【理由表述示范（正面锚点，请模仿这种诚实语气）】
“各源查询完成，未发现已知威胁记录（这不等于安全，本次未实际打开网页，
页面当前真实内容无法确认）。”

【输出格式：严格 JSON，无多余文字】
{
  "verdict": "suspicious" 或 "inconclusive" 或 "no_known_threat_found",
  "reason": "判定理由（30~80字，面向普通用户，通俗且保留不确定性）",
  "confidence": 0到1的小数
}"""


@dataclass
class VerdictSuggestion:
    """判定建议的结构化结果。"""

    verdict: str  # 中间三态之一
    reason: str
    confidence: float
    provider: str  # "deepseek_agent" | "rule_fallback"
    error: str | None = None


_FORBIDDEN_VERDICT_PHRASES = ("绝对安全", "完全安全", "100%安全", "保证安全")


def _parse_verdict_json(raw: str) -> VerdictSuggestion | None:
    if not raw:
        return None
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        s, e = text.find("{"), text.rfind("}")
        if s == -1 or e <= s:
            return None
        text = text[s:e + 1]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    verdict = str(data.get("verdict", "")).strip().lower()
    if verdict not in _MIDDLE_VERDICTS:
        return None
    reason = str(data.get("reason", "")).strip()[:200]
    if not reason or any(p in reason for p in _FORBIDDEN_VERDICT_PHRASES):
        return None
    try:
        confidence = max(0.0, min(1.0, float(data.get("confidence", 0.5))))
    except (TypeError, ValueError):
        confidence = 0.5
    return VerdictSuggestion(
        verdict=verdict, reason=reason, confidence=confidence, provider="deepseek_agent"
    )


def rule_verdict_fallback(
    has_suspicious: bool, weak_authority: bool
) -> VerdictSuggestion:
    """规则回退判定（与 V3 硬编码逻辑一致，保证 agent 失败时行为不变）。"""
    if weak_authority and not has_suspicious:
        return VerdictSuggestion(
            "inconclusive", "权威源仅给出弱信号，证据强度不足以定性", 0.5,
            "rule_fallback",
        )
    if has_suspicious:
        return VerdictSuggestion(
            "suspicious", "存在可疑信号但缺乏权威定性证据，建议谨慎对待", 0.5,
            "rule_fallback",
        )
    return VerdictSuggestion(
        "no_known_threat_found",
        "各源查询完成未发现已知威胁（这不等于安全，本次未打开网页核实内容）",
        0.5, "rule_fallback",
    )


async def agent_verdict_advisor(
    hostname: str,
    evidence_summary: list[dict[str, str]],
    unknowns: list[str],
    source_results: dict[str, str],
    domain_memory: dict[str, Any] | None,
    has_suspicious: bool,
    weak_authority: bool,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> VerdictSuggestion:
    """判定建议智能体：中间三态权衡。失败回退规则（红线）。

    硬约束（B1 修复）：存在可疑信号或弱引擎报警时，
    禁止建议 no_known_threat_found（“已有报警就不得说未发现”，诚实性红线）。
    """

    def _fallback(error: str | None = None) -> VerdictSuggestion:
        s = rule_verdict_fallback(has_suspicious, weak_authority)
        s.error = error
        return s

    if not settings.deepseek_configured:
        return _fallback("未配置 DEEPSEEK_API_KEY")

    payload = {
        "主机名": hostname,
        "证据列表": evidence_summary[:12],
        "不确定项": unknowns[:6],
        "各源结果": source_results,
        "域名历史记忆": (
            domain_memory if domain_memory and domain_memory.get("count")
            else "无（首次检测该域名）"
        ),
    }
    constraint_note = (
        "注意：证据中存在可疑信号或弱引擎报警，你不能建议 no_known_threat_found。"
        if (has_suspicious or weak_authority) else ""
    )
    user_prompt = (
        "检测已完成，请给出中间三态的判定建议 JSON：\n"
        + json.dumps(payload, ensure_ascii=False, indent=1)
        + (f"\n{constraint_note}" if constraint_note else "")
    )

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(
            base_url=settings.deepseek_base_url, timeout=httpx.Timeout(15.0)
        )
    try:
        resp = await client.post(
            "/chat/completions",
            headers={"Authorization": f"Bearer {settings.deepseek_api_key}"},
            json={
                "model": settings.deepseek_model,
                "messages": [
                    {"role": "system", "content": _VERDICT_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.3,
                "max_tokens": 400,
                "stream": False,
                "response_format": {"type": "json_object"},
            },
        )
        if resp.status_code != 200:
            return _fallback(f"DeepSeek HTTP {resp.status_code}")
        data: dict[str, Any] = resp.json()
        raw = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        suggestion = _parse_verdict_json((raw or "").strip())
        if suggestion is None:
            return _fallback("输出无法解析或含违禁表述")
        # 硬约束校验：存在可疑信号或弱引擎报警时禁止 no_known_threat_found
        # （B1：引擎已有报警就不得说“未发现已知威胁”，诚实性红线）
        if (has_suspicious or weak_authority) and suggestion.verdict == "no_known_threat_found":
            return _fallback(
                "建议违反硬约束（存在可疑信号或弱引擎报警时禁止判未发现威胁），被否决"
            )
        return suggestion
    except Exception as exc:
        return _fallback(f"{type(exc).__name__}")
    finally:
        if own_client:
            await client.aclose()
