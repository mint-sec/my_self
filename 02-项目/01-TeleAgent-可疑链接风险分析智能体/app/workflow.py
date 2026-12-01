"""检测工作流编排（三层分流 + 两段式智能体 + 方案第 4 节八步）。

分流结构（节省免费配额，不降低可检测面）：
- Tier 1   本地威胁库 + 域名信号（免费，纯本地）
- Tier 1.5 白名单快速通道：常见官方域名体系 + 无可疑信号 → 跳过所有外查
- Tier 2   被动权威信号：Cloudflare 安全 DNS 拦截 + RDAP 域名注册年龄（免费、无密钥、
            不接触目标服务器）；双 DNS NXDOMAIN + 注册局无记录 → 域名不存在硬规则
- Tier 3   外部权威源复核（花配额）：第一轮由 agent 工具选择（vt/urlscan/both/skip；
            deep_scan 用户覆盖全查），灰色地带二轮决策补查另一源（最多两轮）

判定优先级（方案第 5 节六态；硬规则优先，agent 只有中间三态建议权）：
1. malicious_evidence   本地可信未过期记录命中，或 VT 主流引擎/urlscan 页面级引擎确认恶意
                          （一票否决，agent 无权更改）
2. invalid_link         域名不存在（双 DNS NXDOMAIN + RDAP 无记录，零配额硬规则）
3. check_failed         权威外查失败且无其他可疑信号（检测未完成）
4. suspicious / inconclusive / no_known_threat_found
                          中间三态：agent_verdict_advisor 建议，失败/被否决回退规则判定
                          （存在可疑信号时禁止建议 no_known_threat_found）
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from app.allowlist import fast_track_check, hosting_platform_evidence
from app.agent import (
    BudgetState,
    EscalationFacts,
    agent_escalation_decider,
    agent_second_round_decider,
    agent_verdict_advisor,
    summarize_facts_from_evidence,
)
from app.analysis import analyze_domain
from app.config import Settings
from app.llm import generate_explanation
from app.providers.base import BaseProvider, ProviderResult
from app.providers.urlscan import summarize_urlscan_result
from app.providers.virustotal import summarize_vt_report
from app.schemas import (
    Evidence,
    ErrorInfo,
    Explanation,
    Report,
    SourceInfo,
    TraceStep,
    VERDICT_LABELS,
    VERDICT_RISK_MAP,
    utc_now_iso,
)
from app.threat_db import ThreatDB
from app.url_utils import (
    NormalizedUrl,
    UrlValidationError,
    extract_url_from_text,
    normalize_url,
)

logger = logging.getLogger(__name__)

# VT 报告被认为“太旧”的天数
VT_STALE_DAYS = 90

# RDAP 新域名阈值（与 rdap provider 保持一致）
NEW_DOMAIN_DAYS = 30


class _TraceBuilder:
    """决策轨迹记录器：逐步收集后写入报告 trace 字段。"""

    def __init__(self) -> None:
        self.steps: list[TraceStep] = []

    def add(
        self,
        stage: str,
        actor: str,
        action: str,
        observation: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        confidence: float | None = None,
        duration_ms: int | None = None,
    ) -> None:
        self.steps.append(TraceStep(
            step=len(self.steps) + 1, stage=stage, actor=actor, action=action,
            observation=observation, decision=decision, reason=reason,
            confidence=confidence, duration_ms=duration_ms,
        ))


class EscalationContext:
    """升级决策上下文：Tier 1/2 全部证据收集后交给决策器判断是否花配额调 VT。"""

    def __init__(
        self,
        nu: NormalizedUrl,
        evidence: list[Evidence],
        unknowns: list[str],
        fast_tracked: bool,
        local_db_hit: bool,
        vt_configured: bool,
    ) -> None:
        self.nu = nu
        self.evidence = evidence
        self.unknowns = unknowns
        self.fast_tracked = fast_tracked
        self.local_db_hit = local_db_hit
        self.vt_configured = vt_configured

    @property
    def has_suspicious_signal(self) -> bool:
        return any(e.category == "suspicious_signal" for e in self.evidence)

    @property
    def has_malicious_evidence(self) -> bool:
        return any(e.category == "malicious_evidence" for e in self.evidence)


async def rule_based_escalation(ctx: EscalationContext) -> tuple[bool, str]:
    """批次 1 的规则式升级决策（批次 2 替换为 agent 决策器）。

    规则：
    - 本地已有可信恶意命中 / 白名单快速通道 → 不升级（在工作流上游已拦截）；
    - 其余一律升级（VT 是唯一 URL 级权威源，被动信号无法替代）；
    - 密钥未配置不由决策器判断：升级后由 Provider 自身返回 not_configured，
      保持错误处理路径单一。
    """
    if ctx.local_db_hit:
        return False, "本地威胁库已有可信记录，无需外部查询"
    if ctx.fast_tracked:
        return False, "白名单快速通道：常见官方域名且无可疑信号"
    return True, "非白名单域名，需权威源复核（URL 级证据）"

ACTIONS: dict[str, list[str]] = {
    "malicious_evidence": [
        "不要打开这个链接；如来自短信/邮件/聊天消息，请直接删除并拉黑发送方",
        "如果你已经在该页面输入过密码：立即在官方渠道修改密码，并开启两步验证",
        "可在国家反诈中心 App 或 12321 网络不良与垃圾信息举报平台举报该链接",
    ],
    "suspicious": [
        "不要在这个页面输入密码、验证码、银行卡号等任何个人信息",
        "通过官方渠道核实：打开官方 App 或拨打官方客服电话，确认是否有此业务",
        "如需访问对应服务，手动输入官方域名，不要点击这个链接",
    ],
    "no_known_threat_found": [
        "“未发现已知威胁”不等于安全：本次未实际打开网页，页面内容无法确认",
        "确认链接来源是否可信（官方通知、可信联系人），再决定是否访问",
        "任何时候都不要向不明来源的页面提供密码或验证码",
    ],
    "inconclusive": [
        "证据不足，暂不要据此做决定；可稍后重试检测",
        "通过官方渠道核实该链接来源（官方 App、官方客服电话）",
        "在核实之前，不要输入任何个人信息",
    ],
    "check_failed": [
        "本次检测未完成，不代表链接有问题或没问题，请稍后重试",
        "如情况紧急，可通过官方渠道核实链接来源",
        "重试前请确认网络正常、检测服务配额未耗尽",
    ],
    "invalid_link": [
        "该域名当前不存在，链接打不开：无法访问也就无法套取你的信息",
        "但发送死链的消息本身仍可疑（钓鱼链接常因域名被封停而失效），建议直接删除该消息",
        "如果你曾在这个链接打开过的页面输入过信息，仍建议通过官方渠道修改密码并开启两步验证",
        "若这是内网或专用网络地址，公共 DNS 查不到属正常，此结论不适用",
    ],
}


def _fmt_epoch(epoch: int | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OSError):
        return None


def _vt_evidence_and_flags(result: ProviderResult, nu: NormalizedUrl) -> tuple[list[Evidence], list[str], dict]:
    """把 VT 结果转成证据列表。返回 (证据, 未知项, 标志位)。"""
    evidence: list[Evidence] = []
    unknowns: list[str] = []
    flags: dict[str, bool] = {"weak_evidence": False}

    if result.status == "no_report":
        unknowns.append(
            "VirusTotal 中没有这条完整链接的分析记录（按 URL 精确匹配）；"
            "这不代表相似链接未被记录，也不能说明链接安全"
        )
        return evidence, unknowns, flags

    if result.status != "ok" or not result.data:
        return evidence, unknowns, flags

    summary = summarize_vt_report(result.data, nu.url_id)
    permalink = summary.permalink()
    total_engines = sum(summary.stats.values())
    checked = _fmt_epoch(summary.last_analysis_date)

    if summary.reputable_hits >= 1:
        engines_str = "、".join(summary.reputable_malicious[:6])
        evidence.append(Evidence(
            id="vt:reputable-malicious",
            category="malicious_evidence",
            source="virustotal",
            title=f"VirusTotal：{summary.reputable_hits} 家主流安全厂商标记为恶意",
            detail=(
                f"在 {total_engines} 个参与检测的引擎中，主流厂商（{engines_str}）"
                f"明确将该链接标记为恶意，共 {summary.total_malicious} 个引擎报警"
                + (f"，检测时间 {checked}" if checked else "") + "。"
            ),
            observed=f"reputable_malicious={engines_str}; total_malicious={summary.total_malicious}",
            reference=permalink,
        ))
    elif summary.total_malicious >= 3:
        evidence.append(Evidence(
            id="vt:many-engines",
            category="suspicious_signal",
            source="virustotal",
            title=f"VirusTotal：{summary.total_malicious} 个引擎报警，但无主流厂商确认",
            detail=(
                "报警引擎中不包含主流安全厂商，可信度存疑。部分小引擎存在误报倾向，"
                "该信号只能作为可疑线索，不能据此定性。"
            ),
            observed=f"total_malicious={summary.total_malicious}",
            reference=permalink,
        ))
    elif summary.total_malicious >= 1 or summary.total_suspicious >= 1:
        flags["weak_evidence"] = True
        evidence.append(Evidence(
            id="vt:weak-signals",
            category="informational",
            source="virustotal",
            title="VirusTotal：极少数引擎报警（证据强度不足）",
            detail=(
                f"{summary.total_malicious} 个引擎标记恶意、{summary.total_suspicious} 个标记可疑"
                f"（共 {total_engines} 个引擎参与）。证据强度不足以定性，结论为“证据不足”。"
            ),
            observed=f"malicious={summary.total_malicious}, suspicious={summary.total_suspicious}",
            reference=permalink,
        ))
    else:
        evidence.append(Evidence(
            id="vt:clean-report",
            category="informational",
            source="virustotal",
            title=f"VirusTotal 已有该链接的分析报告：{summary.total_malicious}/{total_engines} 引擎报警",
            detail=(
                "这是一份历史扫描快照：检测时点未发现已知恶意特征。"
                "页面内容可能已发生变化，且“引擎未报警”不构成安全保证。"
                + (f"（最近检测：{checked}）" if checked else "")
            ),
            observed=f"malicious={summary.total_malicious}/{total_engines}",
            reference=permalink,
        ))
        if not summary.has_engine_results:
            unknowns.append("VirusTotal 报告未包含逐引擎明细，主流厂商确认情况未知")

    # 社区投票
    votes = summary.total_votes or {}
    if votes.get("malicious", 0) > 0:
        evidence.append(Evidence(
            id="vt:community-votes",
            category="informational",
            source="virustotal:community",
            title=f"VirusTotal 社区：{votes['malicious']} 人投票标记为恶意",
            detail="社区投票是普通用户的直觉判断，仅作参考，可信度低于引擎检测。",
            observed=f"malicious={votes.get('malicious', 0)}, harmless={votes.get('harmless', 0)}",
            reference=permalink,
        ))

    # 报告时效
    if summary.last_analysis_date:
        age_days = (
            datetime.now(timezone.utc).timestamp() - summary.last_analysis_date
        ) / 86400
        if age_days > VT_STALE_DAYS:
            unknowns.append(f"VirusTotal 报告已超过 {int(age_days)} 天未更新，时效性存疑")

    return evidence, unknowns, flags


def _cf_evidence_and_unknowns(result: ProviderResult) -> tuple[list[Evidence], list[str]]:
    """把 Cloudflare 安全 DNS 结果转成证据。"""
    evidence: list[Evidence] = []
    unknowns: list[str] = []

    if result.status == "no_report":
        for note in result.notes:
            unknowns.append(f"恶意域名拦截信号不可用：{note}")
        if not result.notes:
            unknowns.append("恶意域名拦截信号不可用（域名无解析或查询无结果）")
        return evidence, unknowns

    if result.status != "ok" or not result.data:
        return evidence, unknowns

    if result.data.get("signal") == "security_blocked":
        evidence.append(Evidence(
            id="cf:dns-blocked",
            category="suspicious_signal",
            source="cloudflare_dns",
            title="Cloudflare 安全 DNS 拦截了该域名（域名级恶意信号）",
            detail=(
                "普通 DNS（1.1.1.1）可以解析该域名，但启用恶意域名拦截的安全 DNS（1.1.1.2）"
                "拒绝为其提供解析，说明该域名已被 Cloudflare 恶意域名库收录。"
                "这是域名级信号：拦截针对整个域名，与具体 URL 路径无关；"
                "仅覆盖单一数据源，作为可疑信号而非定性证据。"
            ),
            observed="normal_dns=可解析; security_dns=拦截",
            reference="https://developers.cloudflare.com/1.1.1.2/",
        ))
    elif result.data.get("signal") == "nxdomain":
        # V4-9：阿里公共 DNS 主源判定域名不存在（配合 RDAP 无记录可判"链接无效"）
        evidence.append(Evidence(
            id="cf:nxdomain",
            category="informational",
            source="cloudflare_dns",
            title="公共 DNS 无该域名解析记录（NXDOMAIN）",
            detail=(
                "阿里公共 DNS 对该主机名返回 NXDOMAIN，"
                "说明该域名当前在公共 DNS 体系中不存在，链接很可能无法访问。"
                "注意：内网或专用网络域名在公共 DNS 查不到属正常，"
                "此信号单独不构成任何风险结论。"
            ),
            observed="alidns=NXDOMAIN",
            reference="https://dns.alidns.com/",
        ))
    else:
        evidence.append(Evidence(
            id="cf:dns-clean",
            category="informational",
            source="cloudflare_dns",
            title="Cloudflare 安全 DNS 未拦截该域名",
            detail=(
                "该域名不在 Cloudflare 恶意域名拦截名单中（两个 DNS 均正常解析）。"
                "这只覆盖单一数据源，不代表域名安全，也不代表该具体链接无风险。"
                + ("本次 Cloudflare 安全 DNS 不可达，拦截信号缺失（不代表未拦截）。"
                   if not result.data.get("cf_available", True) else "")
            ),
            observed="normal_dns=可解析; security_dns=可解析",
            reference="https://developers.cloudflare.com/1.1.1.2/",
        ))
    if result.status == "ok" and result.data.get("cf_available") is False:
        unknowns.append("Cloudflare 安全 DNS 不可达：恶意域名拦截信号缺失")
    return evidence, unknowns


def _rdap_evidence_and_unknowns(result: ProviderResult) -> tuple[list[Evidence], list[str]]:
    """把 RDAP 域名年龄结果转成证据。"""
    evidence: list[Evidence] = []
    unknowns: list[str] = []

    if result.status == "no_report":
        for note in result.notes:
            unknowns.append(f"域名年龄未知：{note}")
        if not result.notes:
            unknowns.append("域名年龄未知（注册局无 RDAP 记录）")
        return evidence, unknowns

    if result.status != "ok" or not result.data:
        return evidence, unknowns

    age_days = result.data.get("age_days")
    reg_domain = result.data.get("registered_domain", "")
    reg_date = result.data.get("registration_date", "")

    if result.data.get("is_new"):
        evidence.append(Evidence(
            id="rdap:new-domain",
            category="suspicious_signal",
            source="rdap",
            title=f"域名注册不足 {NEW_DOMAIN_DAYS} 天（新注册域名）",
            detail=(
                f"{reg_domain} 注册于 {reg_date}，距今约 {age_days:.0f} 天。"
                "钓鱼网站大量使用新注册域名（旧域名信誉积累成本高），"
                "新注册是一个统计性可疑信号，但合法新网站同样存在，不能单独定性。"
            ),
            observed=f"age_days={age_days}",
            reference=f"https://rdap.org/domain/{reg_domain}",
        ))
    else:
        years = age_days / 365
        evidence.append(Evidence(
            id="rdap:aged-domain",
            category="informational",
            source="rdap",
            title=f"域名已注册约 {years:.1f} 年（非新注册域名）",
            detail=(
                f"{reg_domain} 注册于 {reg_date}。域名年龄不构成安全保证，"
                "但新注册域名在钓鱼场景中显著高发，该域名不属于新注册。"
            ),
            observed=f"age_days={age_days}",
            reference=f"https://rdap.org/domain/{reg_domain}",
        ))
    return evidence, unknowns


def _urlscan_evidence_and_unknowns(
    result: ProviderResult, nu: NormalizedUrl
) -> tuple[list[Evidence], list[str], dict]:
    """把 urlscan 结果转成证据。返回 (证据, 未知项, 标志位)。

    页面级证据价值：截图 / 最终落地页（重定向链）/ 页面级引擎结论——
    覆盖"必须看到页面才能发现"的威胁形态（假人机验证、诱导输入等）。
    """
    evidence: list[Evidence] = []
    unknowns: list[str] = []
    flags: dict[str, bool] = {"page_evidence": False}

    if result.status == "no_report":
        for note in result.notes:
            unknowns.append(f"页面级证据缺失：{note}")
        if not result.notes:
            unknowns.append("页面级证据缺失：urlscan 覆盖期内无该 URL 的扫描记录")
        return evidence, unknowns, flags

    if result.status != "ok" or not result.data:
        return evidence, unknowns, flags

    try:
        summary = summarize_urlscan_result(result.data, result.data.get("_search_total", 0))
    except ValueError:
        unknowns.append("页面级证据解析失败（数据结构异常）")
        return evidence, unknowns, flags

    flags["page_evidence"] = True
    permalink = summary.result_url
    scan_date = (summary.scan_time or "").split("T")[0]

    # 1) 页面级引擎结论
    if summary.malicious is True:
        extra = ""
        if summary.categories:
            extra += f"引擎威胁分类：{'、'.join(summary.categories)}"
        if summary.brands:
            extra += f"（被仿冒品牌：{'、'.join(summary.brands)}）"
        evidence.append(Evidence(
            id="urlscan:page-malicious",
            category="malicious_evidence",
            source="urlscan",
            title="urlscan 页面级引擎确认该页面恶意",
            detail=(
                f"urlscan 对该页面（扫描于 {scan_date}）的引擎判定为恶意"
                + (f"，可疑评分 {summary.score}" if summary.score is not None else "")
                + (f"。{extra}" if extra else "")
                + "。这是基于真实渲染页面内容的结论，比 URL 级信誉更接近页面实际——"
                "即使 VirusTotal 没有该链接的记录，urlscan 的页面级证据依然有效。"
                "可在 urlscan 查看扫描截图核实。"
            ),
            observed=f"malicious=True, score={summary.score}, categories={summary.categories}",
            reference=permalink,
        ))
    elif summary.suspicious is True:
        evidence.append(Evidence(
            id="urlscan:page-suspicious",
            category="suspicious_signal",
            source="urlscan",
            title="urlscan 页面级引擎标记该页面可疑",
            detail=(
                f"urlscan 对该页面的引擎判定为可疑（扫描于 {scan_date}）"
                + (f"，威胁分类：{'、'.join(summary.categories)}" if summary.categories else "")
                + "。页面级可疑信号值得重视，建议结合截图人工核实页面内容。"
            ),
            observed=f"suspicious=True, score={summary.score}",
            reference=permalink,
        ))
    elif summary.malicious is False:
        evidence.append(Evidence(
            id="urlscan:page-clean",
            category="informational",
            source="urlscan",
            title=f"urlscan 页面扫描未发现恶意特征（{scan_date}）",
            detail=(
                "页面级引擎结论为未发现恶意（这是历史扫描快照，页面内容可能已变；"
                "引擎未报警也不构成安全保证）。可点击查看扫描时的页面截图。"
            ),
            observed=f"malicious=False, score={summary.score}",
            reference=permalink,
        ))
    else:
        unknowns.append("urlscan 扫描记录存在但缺少引擎结论（免费计划常见）")

    # 2) 落地页与重定向信息（页面级特有证据）
    if summary.final_page_url and summary.final_page_url != nu.normalized_url:
        evidence.append(Evidence(
            id="urlscan:page-redirect",
            category="informational",
            source="urlscan",
            title="该链接跳转到了与提交 URL 不同的最终页面",
            detail=(
                f"提交检测的 URL 最终落地为：{summary.final_page_url}。"
                "urlscan 渲染页面时记录了跳转链。落地页与提交 URL 不同本身不是恶意证据"
                "（正常网站也常跳转），但意味着应按落地页域名理解实际访问目标。"
            ),
            observed=summary.final_page_url,
            reference=permalink,
        ))

    # 3) 截图证据（前端可展示）——附加在参考信息里
    if summary.screenshot_url:
        evidence.append(Evidence(
            id="urlscan:screenshot",
            category="informational",
            source="urlscan",
            title=f"页面真实截图可查（{scan_date} 扫描）",
            detail=(
                "urlscan 渲染该页面时留下了截图。这是最直接的页面级证据："
                "你可以在不打开链接的前提下亲眼看到页面当时的样子"
                "（登录页？假验证码？空白页？）。"
            ),
            observed=summary.screenshot_url,
            reference=permalink,
        ))

    # 4) 时效声明
    if summary.is_stale:
        unknowns.append("urlscan 扫描记录距今超过 30 天，页面内容可能已发生变化")

    return evidence, unknowns, flags


async def analyze(
    raw_input: str,
    input_type: str,
    db: ThreatDB,
    vt_provider: BaseProvider,
    settings: Settings,
    llm_client: httpx.AsyncClient | None = None,
    cf_provider: BaseProvider | None = None,
    rdap_provider: BaseProvider | None = None,
    vt_daily_calls: int | None = None,
    urlscan_provider: BaseProvider | None = None,
    urlscan_daily_calls: int | None = None,
    deep_scan: bool = False,
) -> Report:
    """主工作流：校验 → Tier1 本地证据 → Tier1.5 白名单分流 → Tier2 被动信号
    （域名不存在硬规则）→ Tier3 智能体工具选择（深度检测时用户覆盖）
    → 灰色地带二轮决策 → 判定（硬规则否决 + 智能体建议）→ 报告 → 解释。"""
    # ---- 步骤一/二：接收与校验 ----
    # V6-3：粘贴整条短信/邮件正文时先摘出链接（干净链接原样通过，不改变既有语义）
    extracted_url, extracted_note = extract_url_from_text(raw_input)
    if extracted_note:
        raw_input = extracted_url
    nu: NormalizedUrl = normalize_url(raw_input)

    evidence: list[Evidence] = []
    errors: list[ErrorInfo] = []
    unknowns: list[str] = []
    sources: list[SourceInfo] = []
    notes: list[str] = ([extracted_note] if extracted_note else []) + list(nu.notes)
    weak_vt = False
    urlscan_status = "not_used"
    vt_status = "pending"
    vt_result: ProviderResult | None = None
    cf_result: ProviderResult | None = None
    rdap_result: ProviderResult | None = None
    domain_not_exist = False  # 域名不存在硬规则标志（Tier 2 后判定）
    trace = _TraceBuilder()

    # 域名记忆（V4-5）：同域名历史检测结论，反哺 agent 决策；
    # 历史检测过恶意的域名即使现在是死链也要提醒（死链钓鱼场景）
    domain_memory = db.hostname_stats(nu.hostname)
    if domain_memory["count"]:
        mem_verdicts = domain_memory["verdict_counts"]
        mem_note = (
            f"域名记忆：该主机名历史检测 {domain_memory['count']} 次，"
            f"最近结论：{VERDICT_LABELS.get(domain_memory['last_verdict'], domain_memory['last_verdict'])}"
            f"（{domain_memory['last_checked'][:10]}）"
        )
        if mem_verdicts.get("malicious_evidence"):
            mem_note += (
                f"；其中 {mem_verdicts['malicious_evidence']} 次曾发现恶意证据——"
                "钓鱼链接被封停后域名失效属常见现象，发送方仍应视为可疑"
            )
        notes.append(mem_note)

    trace.add(
        stage="tier1_local", actor="workflow",
        action="校验并规范化输入，查询本地威胁库与域名特征信号",
        observation=(
            f"hostname={nu.hostname}；协议={nu.scheme}"
            + (f"；历史检测 {domain_memory['count']} 次（最近：{domain_memory['last_verdict']}）"
               if domain_memory["count"] else "；该域名首次检测")
        ),
    )

    # ---- Tier 1a：本地威胁库 ----
    record = db.lookup(nu.url_id)
    local_db_hit = False

    if record is not None and record.usable_as_malicious:
        local_db_hit = True
        last_seen = record.last_seen
        evidence.append(Evidence(
            id="db:hit",
            category="malicious_evidence",
            source=f"local_db:{record.source}",
            title=f"本地威胁库命中：该链接被 {record.source} 收录为钓鱼/恶意链接",
            detail=(
                f"该链接于 {last_seen} 由威胁情报源 {record.source} 收录，"
                f"记录有效期至 {record.expires_at}。"
            ),
            observed=record.normalized_url,
            reference={
                "openphish": "https://openphish.com/",
                "virustotal": "https://www.virustotal.com/",
                "urlscan": "https://urlscan.io/",
            }.get(record.source, "https://www.virustotal.com/"),
        ))
        sources.append(SourceInfo(
            name="local_threat_db", role="本地威胁记录库", status="ok",
            detail=f"命中 {record.source} 记录（{last_seen} 收录）",
        ))
        sources.append(SourceInfo(
            name="virustotal", role="外部权威：URL 级历史信誉", status="skipped",
            detail="本地已有可信记录，跳过外部查询以节省配额",
        ))
        sources.append(SourceInfo(
            name="urlscan", role="外部权威：页面级证据（截图与落地页）", status="skipped",
            detail="本地已有可信记录，跳过外部查询以节省配额",
        ))
        vt_status = "skipped"
        trace.add(
            stage="tier1_local", actor="workflow",
            action="本地威胁库命中可信恶意记录",
            observation=f"来源 {record.source}，收录于 {last_seen}",
            decision="直接判定恶意，跳过所有外部查询（零配额消耗）",
        )
    else:
        if record is not None:  # 有记录但过期/来源不可信 → 只作参考
            evidence.append(Evidence(
                id="db:stale",
                category="informational",
                source=f"local_db:{record.source}",
                title="本地威胁库有一条已过期/来源待核的记录",
                detail=(
                    f"该链接曾被 {record.source} 收录，但记录已过期（有效期至 {record.expires_at}）"
                    "或来源不在信任列表。按规则不作恶意判定，仅作线索参考。"
                ),
                observed=record.normalized_url,
            ))
            unknowns.append("本地曾有一条过期威胁记录，当前状态未知")
            sources.append(SourceInfo(
                name="local_threat_db", role="本地威胁记录库", status="expired",
                detail="记录已过期，不作为判定依据",
            ))
        else:
            sources.append(SourceInfo(
                name="local_threat_db", role="本地威胁记录库", status="ok",
                detail="未命中（无记录不代表安全）",
            ))

    # ---- Tier 1b：域名信号分析（先于外查，供白名单与升级决策使用） ----
    heur_evi, heur_unknowns = analyze_domain(nu)
    evidence.extend(heur_evi)
    unknowns.extend(heur_unknowns)
    sources.append(SourceInfo(
        name="domain_heuristics", role="本地域名与链接特征分析", status="ok",
        detail=f"识别到 {len(heur_evi)} 条特征信号",
    ))

    # ---- Tier 1.5 / 2 / 3：分流与升级（本地已定性则不再分流） ----
    if not local_db_hit:
        has_suspicious_now = any(e.category == "suspicious_signal" for e in evidence)
        fast_tracked, ft_evidence = fast_track_check(nu, has_suspicious_now)

        # 深度检测（V4-2）穿透白名单快速通道：用户显式要求全查时，
        # 保留白名单证据作参考信息，但被动层与外部源照常执行。
        if fast_tracked and not deep_scan:
            # 白名单快速通道：零网络查询，零配额消耗
            assert ft_evidence is not None
            evidence.append(ft_evidence)
            sources.append(SourceInfo(
                name="allowlist", role="常见域名白名单（快速通道）", status="ok",
                detail=ft_evidence.observed or "官方域名体系命中",
            ))
            sources.append(SourceInfo(
                name="virustotal", role="外部权威：URL 级历史信誉", status="skipped",
                detail="白名单快速通道：跳过外部查询以节省配额",
            ))
            sources.append(SourceInfo(
                name="urlscan", role="外部权威：页面级证据（截图与落地页）", status="skipped",
                detail="白名单快速通道：跳过外部查询以节省配额",
            ))
            vt_status = "skipped"
            trace.add(
                stage="allowlist", actor="workflow",
                action="白名单快速通道命中",
                observation=f"域名属官方域名体系（{ft_evidence.observed}）且无可疑信号",
                decision="跳过被动层与外部查询（零配额）",
                reason="常见可信域名 + 零可疑信号，无需权威复核",
            )
        else:
            hosting_ev = hosting_platform_evidence(nu.hostname)
            if hosting_ev is not None:
                evidence.append(hosting_ev)
            if fast_tracked and deep_scan:
                # 白名单命中但用户深度检测覆盖：保留白名单证据作参考信息
                assert ft_evidence is not None
                evidence.append(ft_evidence)
                sources.append(SourceInfo(
                    name="allowlist", role="常见域名白名单（快速通道）", status="ok",
                    detail=f"白名单命中（{ft_evidence.observed}），但深度检测已覆盖快速通道",
                ))
                trace.add(
                    stage="allowlist", actor="user",
                    action="深度检测覆盖白名单快速通道",
                    observation=f"域名属官方域名体系（{ft_evidence.observed}）且无可疑信号",
                    decision="放弃零配额快速通道，继续被动层与外部查询",
                    reason="用户开启深度检测，要求权威源全查",
                )
            else:
                sources.append(SourceInfo(
                    name="allowlist", role="常见域名白名单（快速通道）", status="skipped",
                    detail="未命中白名单（或存在可疑信号），走完整检测",
                ))

            # ---- Tier 2：被动权威信号（免费、无密钥、不接触目标服务器） ----
            if cf_provider is not None:
                cf_result = await cf_provider.lookup_url(nu)
                trace.add(
                    stage="tier2_passive", actor="provider",
                    action="Cloudflare 安全 DNS 双查询（普通 vs 拦截）",
                    observation=(
                        f"{cf_result.status}"
                        + (f"：{cf_result.data.get('signal')}" if cf_result.data else "")
                    ),
                )
                if cf_result.status == "error" and cf_result.error:
                    errors.append(ErrorInfo(
                        stage="cloudflare_dns", code=cf_result.error.code,
                        message=cf_result.error.message,
                    ))
                    unknowns.append("恶意域名拦截信号缺失（查询失败）")
                sources.append(SourceInfo(
                    name="cloudflare_dns",
                    role="被动信号：恶意域名拦截（Cloudflare 安全 DNS）",
                    status=cf_result.status,
                    detail=(cf_result.error.message if cf_result.error
                            else "域名级信号，非 URL 级"),
                ))
                cf_evi, cf_unknowns = _cf_evidence_and_unknowns(cf_result)
                evidence.extend(cf_evi)
                unknowns.extend(cf_unknowns)
            else:
                unknowns.append("被动信号层未启用：恶意域名拦截信号缺失")

            if rdap_provider is not None:
                rdap_result = await rdap_provider.lookup_url(nu)
                trace.add(
                    stage="tier2_passive", actor="provider",
                    action="RDAP 查询域名注册年龄",
                    observation=(
                        f"{rdap_result.status}"
                        + (f"：{rdap_result.data.get('registered_domain')}"
                           f" 注册约 {rdap_result.data.get('age_days', '?')} 天"
                           if rdap_result.data else "")
                    ),
                )
                if rdap_result.status == "error" and rdap_result.error:
                    errors.append(ErrorInfo(
                        stage="rdap", code=rdap_result.error.code,
                        message=rdap_result.error.message,
                    ))
                    unknowns.append("域名年龄信号缺失（查询失败）")
                sources.append(SourceInfo(
                    name="rdap", role="被动信号：域名注册年龄（RDAP）",
                    status=rdap_result.status,
                    detail=(rdap_result.error.message if rdap_result.error
                            else "注册局公开数据"),
                ))
                rd_evi, rd_unknowns = _rdap_evidence_and_unknowns(rdap_result)
                evidence.extend(rd_evi)
                unknowns.extend(rd_unknowns)
            else:
                unknowns.append("被动信号层未启用：域名年龄信号缺失")

            # ---- 域名不存在硬规则（V4-9：阿里 NXDOMAIN 主源 + 注册局无记录双确认 → 零配额） ----
            # 两个独立被动信号都指向"域名不存在"：外部权威源不可能有更进一步的记录，
            # 查询只会浪费配额 → 直接跳过 Tier 3，判定段走 invalid_link 硬规则。
            # RDAP error（信号缺失 ≠ 域名存在）时不触发硬规则，但阿里 NXDOMAIN 已
            # 进入证据 → agent 决策器凭 dns_says_nonexistent 倾向 skip（省配额降级路径）。
            # 注意排除内网/专用域名误判：证据与建议动作中均有明确声明。
            cf_says_nxdomain = (
                cf_result is not None
                and cf_result.status == "ok"
                and (cf_result.data or {}).get("signal") == "nxdomain"
            )
            domain_not_exist = (
                cf_says_nxdomain
                and rdap_result is not None
                and rdap_result.status == "no_report"
                and (rdap_result.data or {}).get("not_found") is True
            )

            if domain_not_exist:
                evidence.append(Evidence(
                    id="domain:not-exist",
                    category="informational",
                    source="workflow:hard_rule",
                    title="域名不存在：公共 DNS 与域名注册局均无该域名记录",
                    detail=(
                        "阿里公共 DNS 对该主机名返回 NXDOMAIN，且域名注册局（RDAP）"
                        "无该域名记录——两个独立信号都指向该域名当前不存在，链接无法访问。"
                        "外部权威源（VirusTotal/urlscan）不会有更进一步的记录，"
                        "因此跳过外部查询（零配额消耗）。"
                        "注意：内网或专用网络域名在公共体系查不到属正常，此结论不适用。"
                    ),
                    observed=f"hostname={nu.hostname}; alidns=NXDOMAIN; rdap=not_found",
                ))
                vt_status = "skipped"
                sources.append(SourceInfo(
                    name="virustotal", role="外部权威：URL 级历史信誉", status="skipped",
                    detail="域名不存在，外部权威源无记录可查，跳过以节省配额",
                ))
                sources.append(SourceInfo(
                    name="urlscan", role="外部权威：页面级证据（截图与落地页）", status="skipped",
                    detail="域名不存在，外部权威源无记录可查，跳过以节省配额",
                ))
                trace.add(
                    stage="tier2_passive", actor="workflow",
                    action="域名不存在硬规则触发（阿里 NXDOMAIN + 注册局无记录）",
                    observation=f"cf=nxdomain; rdap=not_found; hostname={nu.hostname}",
                    decision="判定链接无效，跳过全部外部查询（零配额消耗）",
                    reason="域名不存在时外部权威源不可能给出有效记录，查询只会浪费配额",
                )

            # ---- Tier 3：升级决策（硬规则优先，其余交给预算感知智能体） ----
            # 密钥是否可用不由这里判断：Provider 自身会返回 not_configured 状态，
            # 保持错误处理路径单一（测试注入 FakeProvider 也走同一条路径）。
            if not domain_not_exist:
                facts = summarize_facts_from_evidence(
                    nu.hostname, [e.id for e in evidence]
                )
                facts.unknown_notes = list(unknowns[:5])
                # 域名年龄补充（若有 RDAP 数据）
                if rdap_provider is not None and rdap_result.status == "ok" and rdap_result.data:
                    age_days = rdap_result.data.get("age_days")
                    if isinstance(age_days, (int, float)):
                        facts.domain_age_years = round(age_days / 365, 1)

                # 可用工具：Provider 自身会返回 not_configured 状态（错误路径单一，
                # 测试注入 FakeProvider 时不需要真实密钥）；urlscan 未注入实例时不可选
                available_tools: list[str] = ["vt"]
                if urlscan_provider is not None:
                    available_tools.append("urlscan")
                budget = BudgetState(
                    vt_calls_today=vt_daily_calls or 0,
                    urlscan_calls_today=urlscan_daily_calls or 0,
                )

                if deep_scan:
                    # V4-2 深度检测：用户显式覆盖智能体工具选择，可用源全查
                    use_vt = "vt" in available_tools
                    use_urlscan = "urlscan" in available_tools
                    reason = "深度检测：用户要求查询全部可用权威源，跳过预算权衡"
                    trace.add(
                        stage="escalation_decision", actor="user",
                        action="深度检测开关生效（覆盖智能体工具选择）",
                        observation=f"可用工具 {('、'.join(available_tools) or '无')}",
                        decision=(
                            "both" if use_vt and use_urlscan
                            else ("skip" if not available_tools else available_tools[0])
                        ),
                        reason=reason,
                    )
                    if not available_tools:
                        errors.append(ErrorInfo(
                            stage="escalation_agent", code="no_available_tools",
                            message="深度检测请求无法执行：两个权威源密钥均未配置",
                        ))
                else:
                    decision_obj = await agent_escalation_decider(
                        facts=facts, budget=budget, settings=settings,
                        available_tools=tuple(available_tools),
                        client=llm_client,
                    )
                    use_vt = decision_obj.use_vt and "vt" in available_tools
                    use_urlscan = decision_obj.use_urlscan and "urlscan" in available_tools
                    reason = decision_obj.reason
                    decider_name = decision_obj.provider
                    trace.add(
                        stage="escalation_decision",
                        actor=("agent" if decider_name == "deepseek_agent" else "workflow"),
                        action=(
                            "预算感知工具选择（权衡证据缺口与两个权威源的互补价值）"
                            if decider_name == "deepseek_agent"
                            else "工具选择决策（智能体不可用，回退保守规则）"
                        ),
                        observation=(
                            f"可疑信号 {facts.suspicious_signal_count} 条；"
                            f"DNS拦截={'是' if facts.dns_blocked else '否'}；"
                            f"新域名={'是' if facts.domain_is_new else '否'}；"
                            f"VT配额已用 {budget.vt_calls_today}/{budget.daily_quota}；"
                            f"可用工具 {('、'.join(available_tools) or '无')}"
                        ),
                        decision=(
                            f"{decision_obj.decision}"
                            + ("" if use_vt == decision_obj.use_vt and use_urlscan == decision_obj.use_urlscan
                               else "（部分工具密钥未配置，已自动收窄）")
                        ),
                        reason=reason,
                        confidence=decision_obj.confidence,
                    )
                    if decision_obj.error:
                        errors.append(ErrorInfo(
                            stage="escalation_agent", code="agent_fallback",
                            message=f"决策智能体回退到规则（{decision_obj.error}）",
                        ))
                notes.append(f"升级决策：{reason}")

                async def _run_vt() -> None:
                    """调用 VirusTotal 并收集证据（第一轮与二轮补查共用）。"""
                    nonlocal vt_status, vt_result, weak_vt
                    vt_result = await vt_provider.lookup_url(nu)
                    vt_status = vt_result.status
                    trace.add(
                        stage="tier3_vt", actor="provider",
                        action="调用 VirusTotal 权威 URL 信誉服务（消耗 1 次免费配额）",
                        observation=(
                            f"HTTP {vt_result.status}"
                            + ("（命中本地缓存，未实际消耗配额）" if vt_result.cached else "")
                        ),
                    )
                    if vt_result.status == "ok":
                        detail = "查询成功" + ("（命中本地缓存）" if vt_result.cached else "")
                        sources.append(SourceInfo(
                            name="virustotal", role="外部权威：URL 级历史信誉",
                            status="ok", detail=detail,
                            cached=vt_result.cached,
                        ))
                        notes.extend(vt_result.notes)
                    elif vt_result.status == "no_report":
                        sources.append(SourceInfo(
                            name="virustotal", role="外部权威：URL 级历史信誉",
                            status="no_report",
                            detail=(
                                "命中本地缓存（近期已确认无记录，未消耗配额）"
                                if vt_result.cached else
                                "服务可达，但没有该 URL 的分析记录（≠安全）"
                            ),
                            cached=vt_result.cached,
                        ))
                    elif vt_result.status == "not_configured":
                        sources.append(SourceInfo(
                            name="virustotal", role="外部权威：URL 级历史信誉",
                            status="not_configured",
                            detail="未配置 API 密钥",
                        ))
                        if vt_result.error:
                            errors.append(ErrorInfo(
                                stage="virustotal", code=vt_result.error.code,
                                message=vt_result.error.message,
                            ))
                    else:  # error
                        sources.append(SourceInfo(
                            name="virustotal", role="外部权威：URL 级历史信誉",
                            status="error",
                            detail=(vt_result.error.message if vt_result.error else "未知错误"),
                        ))
                        if vt_result.error:
                            errors.append(ErrorInfo(
                                stage="virustotal", code=vt_result.error.code,
                                message=vt_result.error.message,
                            ))

                    vt_evi, vt_unknowns, vt_flags = _vt_evidence_and_flags(vt_result, nu)
                    evidence.extend(vt_evi)
                    unknowns.extend(vt_unknowns)
                    # 两轮取或：二轮补查不能冲掉第一轮的弱信号
                    weak_vt = weak_vt or vt_flags.get("weak_evidence", False)
                    # VT 主流厂商确认恶意 → 核验后写回本地库（保存经核验的威胁记录）
                    if vt_result.status == "ok" and vt_result.data:
                        summary = summarize_vt_report(vt_result.data, nu.url_id)
                        if summary.reputable_hits >= 1:
                            try:
                                db.upsert(
                                    url_id=nu.url_id,
                                    normalized_url=nu.normalized_url,
                                    hostname=nu.hostname,
                                    source="virustotal",
                                    validity_days=7.0,
                                )
                                notes.append("已将本次核验的恶意记录写入本地威胁库（有效期 7 天）")
                            except Exception as exc:
                                logger.warning("写入威胁库失败: %s", exc)

                async def _run_urlscan() -> None:
                    """调用 urlscan 并收集页面级证据（第一轮与二轮补查共用）。"""
                    nonlocal urlscan_status
                    us_result = await urlscan_provider.lookup_url(nu)
                    urlscan_status = us_result.status
                    trace.add(
                        stage="tier3_urlscan", actor="provider",
                        action="调用 urlscan.io 页面级证据（截图/落地页/页面引擎结论）",
                        observation=(
                            f"{us_result.status}"
                            + ("（命中本地缓存）" if us_result.cached else "")
                        ),
                    )
                    if us_result.status == "ok":
                        sources.append(SourceInfo(
                            name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                            status="ok",
                            detail="查询成功" + ("（命中本地缓存）" if us_result.cached else ""),
                            cached=us_result.cached,
                        ))
                        notes.extend(us_result.notes)
                    elif us_result.status == "no_report":
                        sources.append(SourceInfo(
                            name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                            status="no_report",
                            detail=(
                                "命中本地缓存（近期已确认无扫描记录，未消耗配额）"
                                if us_result.cached else
                                "覆盖期内无该 URL 的扫描记录（≠安全）"
                            ),
                            cached=us_result.cached,
                        ))
                    elif us_result.status == "not_configured":
                        sources.append(SourceInfo(
                            name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                            status="not_configured", detail="未配置 API 密钥",
                        ))
                        if us_result.error:
                            errors.append(ErrorInfo(
                                stage="urlscan", code=us_result.error.code,
                                message=us_result.error.message,
                            ))
                    else:
                        sources.append(SourceInfo(
                            name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                            status="error",
                            detail=(us_result.error.message if us_result.error else "未知错误"),
                        ))
                        if us_result.error:
                            errors.append(ErrorInfo(
                                stage="urlscan", code=us_result.error.code,
                                message=us_result.error.message,
                            ))

                    us_evi, us_unknowns, us_flags = _urlscan_evidence_and_unknowns(us_result, nu)
                    evidence.extend(us_evi)
                    unknowns.extend(us_unknowns)
                    # urlscan 页面级引擎确认恶意 → 写回本地库
                    if us_result.status == "ok" and us_result.data:
                        try:
                            us_summary = summarize_urlscan_result(
                                us_result.data, us_result.data.get("_search_total", 0)
                            )
                            if us_summary.malicious is True:
                                db.upsert(
                                    url_id=nu.url_id,
                                    normalized_url=nu.normalized_url,
                                    hostname=nu.hostname,
                                    source="urlscan",
                                    validity_days=7.0,
                                )
                                notes.append("已将 urlscan 核验的页面级恶意记录写入本地威胁库（有效期 7 天）")
                        except Exception as exc:
                            logger.warning("urlscan 恶意记录写回失败: %s", exc)

                # ---- Tier 3a：VirusTotal（若被选择） ----
                if use_vt:
                    await _run_vt()
                else:
                    vt_status = "skipped"
                    sources.append(SourceInfo(
                        name="virustotal", role="外部权威：URL 级历史信誉", status="skipped",
                        detail=f"工具选择未调用：{reason}",
                    ))
                    trace.add(
                        stage="tier3_vt", actor="provider",
                        action="未调用 VirusTotal（智能体工具选择）",
                        decision="节省一次免费配额",
                        reason=reason,
                    )

                # ---- Tier 3b：urlscan 页面级证据（若被选择） ----
                urlscan_status = "not_used"
                if use_urlscan and urlscan_provider is not None:
                    await _run_urlscan()
                elif "urlscan" not in available_tools:
                    sources.append(SourceInfo(
                        name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                        status="not_configured", detail="未配置 URLSCAN_API_KEY",
                    ))
                else:
                    sources.append(SourceInfo(
                        name="urlscan", role="外部权威：页面级证据（截图与落地页）",
                        status="skipped", detail=f"工具选择未调用：{reason}",
                    ))

                # ---- 二轮决策（V4-1：灰色地带是否补查另一源，最多两轮） ----
                # 触发条件：第一轮确实查询过至少一个源、未查出恶意证据（否则硬规则
                # 已定性，无需再查）、还有可用而未查的源。深度检测时可用源已全查，
                # 剩余为空自然不触发。决策失败回退保守规则（红线）。
                remaining_tools = [
                    t for t in available_tools
                    if (t == "vt" and not use_vt) or (t == "urlscan" and not use_urlscan)
                ]
                has_malicious_after_first = any(
                    e.category == "malicious_evidence" for e in evidence
                )
                if (use_vt or use_urlscan) and not has_malicious_after_first and remaining_tools:
                    # 二轮预算修正（B9）：把第一轮刚消耗的调用计入，
                    # urlscan 两步调用链（search→result）占 2 个请求
                    second_budget = BudgetState(
                        vt_calls_today=budget.vt_calls_today + (1 if use_vt else 0),
                        urlscan_calls_today=budget.urlscan_calls_today + (2 if use_urlscan else 0),
                    )
                    first_round_summary = {
                        "已查询的源": [
                            t for t in ("vt", "urlscan")
                            if (t == "vt" and use_vt) or (t == "urlscan" and use_urlscan)
                        ],
                        "VT状态": vt_status if use_vt else "未查询",
                        "urlscan状态": urlscan_status if use_urlscan else "未查询",
                        "两源新增证据": [
                            e.id for e in evidence
                            if e.source in ("virustotal", "urlscan")
                        ],
                        "可疑信号总数": sum(
                            1 for e in evidence if e.category == "suspicious_signal"
                        ),
                        "最近未知项": unknowns[-3:],
                    }
                    second_decision = await agent_second_round_decider(
                        facts=facts, budget=second_budget,
                        first_round_summary=first_round_summary,
                        remaining_tools=tuple(remaining_tools),
                        settings=settings, client=llm_client,
                    )
                    trace.add(
                        stage="second_round_decision",
                        actor=("agent" if second_decision.provider == "deepseek_agent" else "workflow"),
                        action=(
                            "二轮补充决策（第一轮未定性，权衡是否补查另一源）"
                            if second_decision.provider == "deepseek_agent"
                            else "二轮补充决策（智能体不可用，回退保守规则）"
                        ),
                        observation=(
                            f"第一轮已查询 {('、'.join(first_round_summary['已查询的源']))}，"
                            f"未查出恶意证据；剩余可查源 {('、'.join(remaining_tools))}"
                        ),
                        decision=second_decision.action,
                        reason=second_decision.reason,
                        confidence=second_decision.confidence,
                    )
                    if second_decision.error:
                        errors.append(ErrorInfo(
                            stage="second_round_agent", code="agent_fallback",
                            message=f"二轮决策智能体回退到规则（{second_decision.error}）",
                        ))
                    notes.append(f"二轮决策：{second_decision.reason}")

                    if second_decision.query_other:
                        if "vt" in remaining_tools:
                            await _run_vt()
                        if "urlscan" in remaining_tools:
                            await _run_urlscan()

    # ---- 步骤六/七：规范化与判定（硬规则否决 + 智能体建议权） ----
    has_malicious = any(e.category == "malicious_evidence" for e in evidence)
    has_suspicious = any(e.category == "suspicious_signal" for e in evidence)
    # 权威源失败判定：确实发起了查询的源全部 error/not_configured，
    # 且没有任何一个源成功返回（ok/no_report 都算"完成了查询"）
    queried_vt = vt_status not in ("skipped", "not_used")
    queried_urlscan = urlscan_status not in ("skipped", "not_used")
    vt_failed = vt_status in ("error", "not_configured")
    urlscan_failed = urlscan_status in ("error", "not_configured")
    any_source_ok = (queried_vt and not vt_failed) or (queried_urlscan and not urlscan_failed)
    selected_sources_failed = (queried_vt or queried_urlscan) and not any_source_ok

    verdict_source_note: str | None = None  # 判定来源说明（trace reason 用）

    if has_malicious:
        # 硬规则 1：恶意证据一票否决（agent 无权更改）
        verdict = "malicious_evidence"
        verdict_source_note = "硬规则：存在可信恶意证据，一票否决（智能体无权更改）"
    elif domain_not_exist:
        # 硬规则 2：域名不存在（Tier 2 后已零配额拦截）
        verdict = "invalid_link"
        verdict_source_note = "硬规则：双 DNS NXDOMAIN + 注册局无记录，判定链接无效"
    elif selected_sources_failed:
        # 硬规则 3：被查询的权威源全部失败且无可定性证据
        if has_suspicious:
            verdict = "suspicious"
            unknowns.append("外部权威查询未完成，结论仅基于本地与被动信号，可信度受限")
        else:
            verdict = "check_failed"
        verdict_source_note = "硬规则：被查询的权威源全部失败，无可定性证据"
    else:
        # ---- 中间三态：判定建议智能体（失败/被否决回退规则，可靠性红线） ----
        # agent 只有权衡 suspicious / inconclusive / no_known_threat_found；
        # 存在可疑信号时禁止建议 no_known_threat_found（agent.py 内硬约束校验）。
        suggestion = await agent_verdict_advisor(
            hostname=nu.hostname,
            evidence_summary=[
                {"id": e.id, "category": e.category, "title": e.title}
                for e in evidence[:12]
            ],
            unknowns=unknowns,
            source_results={"vt": vt_status, "urlscan": urlscan_status},
            domain_memory=domain_memory,
            has_suspicious=has_suspicious,
            weak_authority=weak_vt,
            settings=settings,
            client=llm_client,
        )
        verdict = suggestion.verdict
        if suggestion.provider == "deepseek_agent":
            verdict_source_note = f"判定建议智能体建议被采纳：{suggestion.reason}"
        elif suggestion.error and suggestion.error.startswith("建议违反硬约束"):
            verdict_source_note = (
                f"智能体建议被硬规则否决（{suggestion.error}），回退规则判定"
            )
        else:
            verdict_source_note = (
                f"判定建议智能体不可用，回退规则判定（{suggestion.error or '未知原因'}）"
            )
        trace.add(
            stage="verdict_suggestion",
            actor=("agent" if suggestion.provider == "deepseek_agent" else "workflow"),
            action=(
                "判定建议智能体权衡中间三态（可疑 / 证据不足 / 未发现已知威胁）"
                if suggestion.provider == "deepseek_agent"
                else "判定建议（智能体不可用或被硬规则否决，回退保守规则）"
            ),
            observation=(
                f"证据 {len(evidence)} 条，其中可疑信号 "
                f"{sum(1 for e in evidence if e.category == 'suspicious_signal')} 条；"
                f"VT 状态 {vt_status}；urlscan 状态 {urlscan_status}；"
                f"该域名历史检测 {domain_memory['count']} 次"
            ),
            decision=f"建议 {suggestion.verdict}",
            reason=suggestion.reason,
            confidence=suggestion.confidence,
        )
        if suggestion.error:
            errors.append(ErrorInfo(
                stage="verdict_agent", code="agent_fallback",
                message=f"判定建议智能体回退到规则（{suggestion.error}）",
            ))

    # 全局诚实声明：不访问网页内容
    unknowns.append("本次检测未实际打开网页，页面当前真实内容未知（基于链接字符串与已有情报）")

    # ---- 检测历史落库（V4-5 域名记忆；失败不影响报告） ----
    try:
        db.record_detection(nu.hostname, verdict, nu.url_id)
    except Exception as exc:
        logger.warning("检测历史写入失败: %s", exc)

    trace.add(
        stage="verdict", actor="workflow",
        action="按证据优先级完成六态判定与分级告警生成",
        observation=(
            f"恶意证据 {sum(1 for e in evidence if e.category == 'malicious_evidence')} 条；"
            f"可疑信号 {sum(1 for e in evidence if e.category == 'suspicious_signal')} 条；"
            f"VT 状态 {vt_status}；urlscan 状态 {urlscan_status}"
        ),
        decision=f"{verdict}（{VERDICT_LABELS[verdict]}）",
        reason=verdict_source_note,
    )

    actions = ACTIONS[verdict]

    # ---- 步骤七续：生成解释（LLM 或模板，绝不阻塞） ----
    explanation, llm_error = await generate_explanation(
        settings=settings,
        verdict_label=VERDICT_LABELS[verdict],
        risk_level=VERDICT_RISK_MAP[verdict],
        hostname=nu.hostname,
        evidence=evidence,
        unknowns=unknowns,
        actions=actions,
        client=llm_client,
    )
    if llm_error:
        errors.append(ErrorInfo(stage="llm", code="llm_failed", message=llm_error))
    sources.append(SourceInfo(
        name=f"explanation:{explanation.provider}",
        role="证据解释生成",
        status="ok",
        detail=explanation.note or ("AI 依据上述证据生成" if explanation.provider == "deepseek" else "内置规则模板生成"),
    ))

    return Report(
        input_type=input_type,
        normalized_url=nu.normalized_url,
        hostname=nu.hostname,
        hostname_unicode=(nu.hostname_unicode if nu.hostname_unicode != nu.hostname else None),
        risk_level=VERDICT_RISK_MAP[verdict],
        verdict_status=verdict,
        verdict_label=VERDICT_LABELS[verdict],
        evidence=evidence,
        sources=sources,
        checked_at=utc_now_iso(),
        unknowns=unknowns,
        recommended_actions=actions,
        errors=errors,
        explanation=explanation,
        notes=notes,
        trace=trace.steps,
    )

