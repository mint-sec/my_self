"""统一风险报告结构（工作流步骤五/七）。

风险状态六态（方案第 5 节五态 + V3-1a 链接无效，禁止只有“安全/不安全”两态）：
- malicious_evidence   发现可信恶意证据
- suspicious           存在可疑信号
- no_known_threat_found 当前未发现已知威胁（≠安全）
- inconclusive         证据不足或来源冲突
- check_failed         检测未能完成
- invalid_link         链接无效（域名不存在：双 DNS NXDOMAIN + 注册局无记录，
                       零配额硬规则判定；≠安全，若为内网/专用域名此结论不适用）
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

VerdictStatus = Literal[
    "malicious_evidence",
    "suspicious",
    "no_known_threat_found",
    "inconclusive",
    "check_failed",
    "invalid_link",
]

RiskLevel = Literal["high", "medium", "low", "unknown"]

EvidenceCategory = Literal[
    "malicious_evidence",  # 恶意证据
    "suspicious_signal",   # 可疑信号
    "informational",       # 参考信息
    "positive",            # 正面/一致性信息
]

# 风险等级映射：no_known_threat_found → low（前端必须附带“低已知风险≠绝对安全”的措辞）
VERDICT_RISK_MAP: dict[str, str] = {
    "malicious_evidence": "high",
    "suspicious": "medium",
    "no_known_threat_found": "low",
    "inconclusive": "unknown",
    "check_failed": "unknown",
    "invalid_link": "low",  # 域名不存在→当前无法访问；但来源可疑性未知，非安全声明
}

VERDICT_LABELS: dict[str, str] = {
    "malicious_evidence": "发现可信恶意证据",
    "suspicious": "存在可疑信号",
    "no_known_threat_found": "当前未发现已知威胁",
    "inconclusive": "证据不足或来源冲突",
    "check_failed": "检测未能完成",
    "invalid_link": "链接无效（域名不存在）",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Evidence(BaseModel):
    """一条可追溯的证据。"""

    id: str
    category: EvidenceCategory
    source: str  # 如 "local_db:openphish" / "virustotal" / "heuristics:punycode"
    title: str
    detail: str
    observed: str | None = None  # 原始观测值（尽量保留原样，便于追溯）
    reference: str | None = None  # 证据出处链接（如 VT 报告页）


class SourceInfo(BaseModel):
    """本次检测动用的数据来源及其状态。"""

    name: str
    role: str
    status: str  # ok / no_report / error / skipped / not_configured / expired
    detail: str | None = None
    # V5：缓存命中标志（体验桶扣费依据——缓存命中不消耗平台 key 配额）
    cached: bool = False


class ErrorInfo(BaseModel):
    """非致命错误记录：报告仍生成，但明确告知哪一环失败了。"""

    stage: str
    code: str
    message: str


class TraceStep(BaseModel):
    """决策轨迹一步：智能体/工作流做了什么、看到了什么、为什么这样决策。

    用于前端决策轨迹面板（评委可见的"智能体思考过程"）。
    """

    step: int
    stage: str          # tier1_local / allowlist / tier2_passive / escalation_decision /
                        # tier3_vt / tier3_urlscan / second_round_decision /
                        # verdict_suggestion / verdict
    actor: str          # workflow / agent / provider / user
    action: str         # 做了什么
    observation: str | None = None  # 看到了什么（摘要）
    decision: str | None = None     # 由此产生的决策/结论
    reason: str | None = None       # 决策理由（agent 时为其自述理由）
    confidence: float | None = None
    duration_ms: int | None = None


class Explanation(BaseModel):
    """面向普通用户的解释（LLM 或规则模板生成）。

    分级强告警结构化字段（可选）：高危时前端渲染为禁令式告警卡，
    低风险时仅提供平实摘要。text 始终有值（兼容旧渲染路径）。
    """

    text: str  # 连贯摘要段（兼容字段，始终非空）
    provider: str  # "deepseek" / "template"
    note: str | None = None
    # ---- 分级强告警（结构化，高危场景使用） ----
    headline: str | None = None          # 一句话结论
    warning: str | None = None           # 禁令式警示（仅 malicious/suspicious）
    risks: list[str] = Field(default_factory=list)        # 具体风险点
    what_if_clicked: str | None = None   # 点开后可能发生什么（推断语气）
    remediation: list[str] = Field(default_factory=list)  # 已点开/已输入信息怎么办


class AnalyzeRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=4096)
    input_type: str = Field("url", pattern="^(url|qr)$")
    # 深度检测开关（V4-2 前端接入）：True 时跳过智能体工具选择，双源全查
    deep_scan: bool = Field(False, description="深度检测：忽略预算权衡，查询全部可用权威源")


class AnalyzeErrorResponse(BaseModel):
    error: dict[str, str]


class Report(BaseModel):
    """统一风险报告（方案第 5 节要求的全部字段 + explanation）。"""

    input_type: str
    normalized_url: str
    hostname: str
    hostname_unicode: str | None = None
    risk_level: RiskLevel
    verdict_status: VerdictStatus
    verdict_label: str
    evidence: list[Evidence]
    sources: list[SourceInfo]
    checked_at: str
    unknowns: list[str]
    recommended_actions: list[str]
    errors: list[ErrorInfo]
    explanation: Explanation
    trace: list[TraceStep] = Field(default_factory=list)  # 决策轨迹（批次 2）
    notes: list[str] = Field(default_factory=list)  # 规范化说明等补充信息
