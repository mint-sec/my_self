"""P3 + 批次1-4：用 DeepSeek 把检测证据翻译成普通用户能看懂的分级告警。

边界（方案第 1/6 节，不可妥协）：
- LLM 只负责“解释已获得的证据”，不负责凭空判定网址是否恶意；
- 禁止把“未发现已知威胁”说成“安全”；禁止编造证据之外的事实；
- 对“点开会发生什么”只能用推断语气（可能/通常），不得断言页面具体内容；
- 无密钥或调用失败时自动降级为规则模板解释，报告永不因 LLM 失败而中断。

分级话术策略（按 verdict 动态选择）：
- malicious_evidence → 禁令式警示先行（“不要打开”），后果具象化，补救动作前置；
- suspicious          → 强警示但保留判断空间；
- no_known_threat_found → 平实摘要 + 不确定性声明；
- inconclusive / check_failed → 平实说明与重试指引；
- invalid_link        → 平实说明链接打不开，但发送方仍可疑（钓鱼链接常因封停而死链）。
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx

from app.config import Settings
from app.schemas import Evidence, Explanation

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """你是面向普通用户（完全不具备网络安全知识）的链接风险报告解释器。
你的任务：把检测证据转化为分级、可执行的告警内容，输出严格的 JSON。

【不可违反的规则】
1. 只能使用我提供的证据中的事实；禁止编造、外推或引用证据之外的信息；
2. “未发现已知威胁”绝对不能说成“安全”，必须保留不确定性表述；
3. 保持证据原有的确定性程度：恶意证据、可疑信号、未发现异常、无法检测必须区分清楚；
4. 描述风险后果时用“可能/通常会/往往”等推断语气，不得断言页面上具体有什么；
5. 不使用恐吓性夸张语言，但高危场景必须直接明确地说“不要打开”。

【告警强度分级】
- 结论为“发现可信恶意证据”：warning 必须是禁令式，第一句就是不要打开/立即停止；
- 结论为“存在可疑信号”：warning 为强警示，建议暂缓访问并核实来源，保留判断空间；
- 结论为“链接无效（域名不存在）”：warning 为 null，语气平实，说明链接打不开但发送死链的消息本身仍可疑；
- 结论为“未发现已知威胁”/“证据不足”/“检测未能完成”：warning 为 null，语气平实。

【输出格式：严格 JSON，不要 markdown 代码块，不要多余文字】
{
  "headline": "一句话结论（15~25字，直白）",
  "warning": "禁令式警示（高危时必填，其他为 null）",
  "risks": ["2~4条具体风险，每条15~40字，基于证据"],
  "what_if_clicked": "如果点开可能发生什么（60~120字，推断语气；无风险场景为 null）",
  "remediation": ["已点开/已输入信息时的补救动作，1~3条；无风险场景为空数组"],
  "summary": "连贯摘要段（120~200字，2~3句，平实易懂）"
}"""

# few-shot：三种典型场景的参考输出（消除模板感、锚定分级语气）
_FEWSHOT_EXAMPLES = [
    {
        "role": "user",
        "content": json.dumps({
            "结论": "发现可信恶意证据",
            "风险等级": "high",
            "主机名": "oopz.live",
            "证据列表": [
                {"类别": "恶意证据", "标题": "本地威胁库命中：该链接被 virustotal 收录为钓鱼/恶意链接"},
                {"标题": "使用常被滥用的顶级域名 .live", "类别": "可疑信号"},
            ],
        }, ensure_ascii=False),
    },
    {
        "role": "assistant",
        "content": json.dumps({
            "headline": "这条链接已被安全引擎确认为恶意，不要打开",
            "warning": "⛔ 不要打开这个链接，也不要在里面输入任何账号、密码或验证码",
            "risks": [
                "多家主流安全厂商已把它标记为钓鱼或恶意链接",
                "这类页面通常伪装成登录或验证页面，用来窃取你输入的账号密码",
                "链接来自短信或聊天消息时，发送方很可能在冒充官方机构",
            ],
            "what_if_clicked": "点开后你通常会看到一个以假乱真的登录页或中奖通知，页面会不断诱导你输入手机号、密码或验证码。一旦提交，攻击者往往会在几分钟内尝试登录你的真实账号。",
            "remediation": [
                "如果已经输入过密码：立即打开官方 App 修改密码，并开启两步验证",
                "把这条消息删除，可在国家反诈中心 App 或 12321 平台举报",
            ],
            "summary": "对 oopz.live 的检测发现了可信的恶意证据：主流安全厂商已将其收录为钓鱼或恶意链接。这类链接常伪装成官方页面骗取账号信息，建议直接删除并举报。如果已经输入过密码，请立即在官方渠道修改。",
        }, ensure_ascii=False),
    },
    {
        "role": "user",
        "content": json.dumps({
            "结论": "存在可疑信号",
            "风险等级": "medium",
            "主机名": "paypa1-secure-login.top",
            "证据列表": [
                {"类别": "可疑信号", "标题": "包含 PayPal 相关字样，但域名不属于其官方域名"},
                {"类别": "可疑信号", "标题": "使用常被滥用的顶级域名 .top"},
            ],
        }, ensure_ascii=False),
    },
    {
        "role": "assistant",
        "content": json.dumps({
            "headline": "这个域名在仿冒 PayPal，但还没被确认为恶意",
            "warning": "⚠ 先别打开：域名仿冒 PayPal 官方网站，来源未经核实",
            "risks": [
                "域名中的 paypa1 是用数字 1 冒充字母 l 的典型仿冒手法",
                "它并不属于 PayPal 的官方域名体系",
                "配套的 verify-account 路径是钓鱼页面的常见构造",
            ],
            "what_if_clicked": "如果这是钓鱼页面，你看到的很可能是一个 PayPal 风格的登录框，输入的密码会直接发给搭建者。目前没有权威引擎确认它恶意，但仿冒特征已经比较明显。",
            "remediation": [
                "如需访问 PayPal：手动输入官方网址 paypal.com，不要点这条链接",
                "如果已经输入过密码：立即在 PayPal 官网修改并开启两步验证",
            ],
            "summary": "对 paypa1-secure-login.top 的检测没有发现确凿的恶意记录，但发现多个仿冒 PayPal 的可疑信号：数字 1 冒充字母 l、非官方域名、可疑后缀。在核实来源之前不要输入任何个人信息，访问 PayPal 请手动输入官方网址。",
        }, ensure_ascii=False),
    },
    {
        "role": "user",
        "content": json.dumps({
            "结论": "当前未发现已知威胁",
            "风险等级": "low",
            "主机名": "example.org",
            "证据列表": [
                {"类别": "参考信息", "标题": "Cloudflare 安全 DNS 未拦截该域名"},
            ],
            "不确定项": ["本次检测未实际打开网页"],
        }, ensure_ascii=False),
    },
    {
        "role": "assistant",
        "content": json.dumps({
            "headline": "未发现这个链接的已知威胁记录",
            "warning": None,
            "risks": [],
            "what_if_clicked": None,
            "remediation": [],
            "summary": "目前的检测没有发现 example.org 的已知威胁记录，也没有明显可疑信号。需要说明的是，这并不等于安全：本次检测没有实际打开网页，页面的真实内容无法确认。如果链接来自陌生消息，仍建议先核实发送方再访问。",
        }, ensure_ascii=False),
    },
]


def template_explanation(
    verdict_label: str,
    hostname: str,
    evidence: list[Evidence],
    unknowns: list[str],
) -> str:
    """规则模板解释：无 LLM 或 LLM 失败时的兜底，保证报告永远可读。"""
    suspicious = [e for e in evidence if e.category == "suspicious_signal"]
    malicious = [e for e in evidence if e.category == "malicious_evidence"]

    if verdict_label == "发现可信恶意证据":
        head = f"对 {hostname} 的检测发现了可信的恶意证据。"
        if malicious:
            head += f"主要依据是：{malicious[0].title}。"
        body = "这类证据来自安全机构或威胁情报库的明确记录，可信度较高。建议不要打开这个链接；"
        body += "如果它来自短信或聊天消息，请直接删除，并可向 12321 或国家反诈中心举报。"
        return head + body

    if verdict_label == "存在可疑信号":
        head = f"对 {hostname} 的检测没有发现确凿的恶意证据，但发现了可疑信号，建议谨慎对待。"
        if suspicious:
            head += f"最值得注意的是：{suspicious[0].title}——{suspicious[0].detail.split('。')[0]}。"
        body = "可疑信号不等于恶意结论，但意味着这个链接有仿冒或诱导的可能。"
        body += "在确认来源可靠之前，不要在其中输入密码、验证码或个人信息。"
        return head + body

    if verdict_label == "当前未发现已知威胁":
        head = f"目前的检测没有发现 {hostname} 的已知威胁记录，也没有发现明显可疑信号。"
        body = "请注意：这不等于“安全”。本次结论只基于已有情报和链接本身的信息，"
        body += "没有实际打开这个网页，页面当前的真实内容无法确认。"
        if unknowns:
            body += f"仍有不确定的部分，例如：{unknowns[0]}。"
        return head + body

    if verdict_label == "证据不足或来源冲突":
        head = f"对 {hostname} 的检测结果证据不足，暂时无法给出倾向性结论。"
        body = "不同来源给出了弱信号或互相矛盾的信息，不足以定性。建议稍后重试，"
        body += "或通过官方渠道（官方 App、官方客服电话）核实该链接的来源后再决定是否访问。"
        return head + body

    if verdict_label == "链接无效（域名不存在）":
        head = f"对 {hostname} 的检测发现该域名当前不存在：公共 DNS 与域名注册局均无记录，链接打不开。"
        body = "域名不存在时页面无法访问，也就无法套取信息。但发送死链的消息本身仍可疑："
        body += "钓鱼链接常因域名被封停而失效，建议直接删除该消息。"
        body += "如果你此前访问过这类页面并输入过信息，仍建议尽快修改密码。"
        body += "另外，内网或专用网络域名在公共体系查不到属正常，此结论不适用。"
        return head + body

    # 检测未能完成
    head = f"对 {hostname} 的检测未能完成，本次没有得到可靠结论。"
    body = "通常是外部检测服务暂时不可用（网络超时、频率限制或服务故障）。"
    body += "这不代表链接有问题，也不代表它没问题。建议稍等片刻后重试。"
    return head + body


def build_template_explanation(
    verdict_label: str,
    hostname: str,
    evidence: list[Evidence],
    unknowns: list[str],
) -> Explanation:
    """模板路径的完整结构化解释（分级告警字段 + 摘要文本）。"""
    text = template_explanation(verdict_label, hostname, evidence, unknowns)
    malicious = [e for e in evidence if e.category == "malicious_evidence"]
    suspicious = [e for e in evidence if e.category == "suspicious_signal"]

    if verdict_label == "发现可信恶意证据":
        risks = [e.title for e in malicious[:2]] + [
            "这类页面通常伪装成登录或验证页面，用来窃取输入的账号密码",
            "如果链接来自短信或聊天消息，发送方很可能在冒充官方机构",
        ]
        return Explanation(
            text=text, provider="template",
            headline=f"{hostname} 已被确认为恶意链接",
            warning="⛔ 不要打开这个链接，也不要在其中输入任何账号、密码或验证码",
            risks=risks[:4],
            what_if_clicked=(
                "点开后通常会看到以假乱真的登录页或通知页，页面会不断诱导你输入手机号、"
                "密码或验证码；一旦提交，对方可能立即用这些信息尝试登录你的真实账号。"
            ),
            remediation=[
                "如果已经输入过密码：立即在官方 App 或官网修改密码，并开启两步验证",
                "如果来自短信或聊天消息：删除消息并拉黑发送方",
                "可在国家反诈中心 App 或 12321 平台举报这条链接",
            ],
        )

    if verdict_label == "存在可疑信号":
        risks = [e.title for e in suspicious[:3]]
        return Explanation(
            text=text, provider="template",
            headline=f"{hostname} 存在可疑信号，来源未经核实",
            warning="⚠ 先别打开：确认来源可靠之前，不要输入任何个人信息",
            risks=risks or ["链接存在与钓鱼页面相似的特征"],
            what_if_clicked=(
                "如果这确实是仿冒页面，你看到的可能是与真实网站高度相似的登录框，"
                "输入的凭据会直接发给搭建者。目前尚无权威引擎确认其恶意，请先核实来源。"
            ),
            remediation=[
                "如需访问对应服务：手动输入官方域名，不要点击这条链接",
                "如果已经输入过密码：立即在官方渠道修改并开启两步验证",
            ],
        )

    if verdict_label == "当前未发现已知威胁":
        return Explanation(
            text=text, provider="template",
            headline=f"未发现 {hostname} 的已知威胁记录（这并不等于安全）",
            warning=None, risks=[],
            what_if_clicked=None, remediation=[],
        )

    if verdict_label == "证据不足或来源冲突":
        return Explanation(
            text=text, provider="template",
            headline=f"对 {hostname} 的证据不足，暂时无法定论",
            warning=None, risks=[],
            what_if_clicked=None, remediation=[],
        )

    if verdict_label == "链接无效（域名不存在）":
        return Explanation(
            text=text, provider="template",
            headline=f"{hostname} 域名不存在，这条链接当前打不开",
            warning=None,
            risks=[
                "发送死链的消息仍可疑：钓鱼链接常因域名被封停而失效，建议直接删除",
            ],
            what_if_clicked=None,
            remediation=[
                "如果此前曾在类似页面输入过密码：仍建议通过官方渠道修改密码并开启两步验证",
            ],
        )

    return Explanation(
        text=text, provider="template",
        headline=f"对 {hostname} 的检测未能完成",
        warning=None, risks=[],
        what_if_clicked=None, remediation=[],
    )


def _build_user_prompt(
    verdict_label: str,
    risk_level: str,
    hostname: str,
    evidence: list[Evidence],
    unknowns: list[str],
    actions: list[str],
) -> str:
    compact_evidence = [
        {
            "类别": e.category,
            "标题": e.title,
            "说明": e.detail[:160],
            "来源": e.source,
        }
        for e in evidence[:10]
    ]
    payload = {
        "结论": verdict_label,
        "风险等级": risk_level,
        "主机名": hostname,
        "证据列表": compact_evidence,
        "不确定项": unknowns[:6],
        "建议动作": actions[:5],
    }
    return "请基于以下检测证据生成告警 JSON：\n" + json.dumps(
        payload, ensure_ascii=False, indent=1
    )


def _parse_llm_json(raw: str) -> dict[str, Any] | None:
    """解析模型输出中的 JSON（容忍 ```json 围栏与前后杂文）。"""
    if not raw:
        return None
    text = raw.strip()
    # 剥离 markdown 围栏
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        # 截取首个 { 到最后一个 }（容忍模型前后加说明文字）
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return None
        text = text[start:end + 1]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    return data


def _coerce_explanation_fields(data: dict[str, Any]) -> dict[str, Any]:
    """把 LLM JSON 规整为 Explanation 字段（类型容错 + 长度限制）。"""

    def _s(key: str) -> str | None:
        v = data.get(key)
        return v.strip()[:200] if isinstance(v, str) and v.strip() else None

    def _lst(key: str, limit: int = 4) -> list[str]:
        v = data.get(key)
        if not isinstance(v, list):
            return []
        out = []
        for item in v:
            if isinstance(item, str) and item.strip():
                out.append(item.strip()[:200])
            if len(out) >= limit:
                break
        return out

    warning = _s("warning")
    # 诚实性硬约束：任何情况下禁止出现绝对安全类表述（与测试违禁词表一致）
    forbidden = ("绝对安全", "完全安全", "100%安全", "保证安全")
    if warning is not None and any(f in warning for f in forbidden):
        warning = None

    return {
        "headline": _s("headline"),
        "warning": warning,
        "risks": _lst("risks"),
        "what_if_clicked": _s("what_if_clicked"),
        "remediation": _lst("remediation", limit=3),
    }


async def generate_explanation(
    settings: Settings,
    verdict_label: str,
    risk_level: str,
    hostname: str,
    evidence: list[Evidence],
    unknowns: list[str],
    actions: list[str],
    client: httpx.AsyncClient | None = None,
) -> tuple[Explanation, str | None]:
    """生成解释。返回 (Explanation, llm_error_message|None)。

    llm_error_message 非空时表示 LLM 失败、已降级为模板，供 workflow 记入 errors。
    """
    fallback_note = "DeepSeek 调用失败，已降级为内置规则模板解释"
    if not settings.deepseek_configured:
        template = build_template_explanation(verdict_label, hostname, evidence, unknowns)
        return (
            Explanation(
                **{**template.model_dump(),
                   "note": "未配置 DEEPSEEK_API_KEY，使用内置规则模板解释"},
            ),
            None,
        )

    user_prompt = _build_user_prompt(
        verdict_label, risk_level, hostname, evidence, unknowns, actions
    )
    messages = [{"role": "system", "content": _SYSTEM_PROMPT}]
    messages.extend(_FEWSHOT_EXAMPLES)
    messages.append({"role": "user", "content": user_prompt})

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(
            base_url=settings.deepseek_base_url,
            timeout=httpx.Timeout(30.0),
        )
    try:
        resp = await client.post(
            "/chat/completions",
            headers={"Authorization": f"Bearer {settings.deepseek_api_key}"},
            json={
                "model": settings.deepseek_model,
                "messages": messages,
                "temperature": 0.6,
                "max_tokens": 900,
                "stream": False,
                "response_format": {"type": "json_object"},
            },
        )
        if resp.status_code != 200:
            logger.warning("DeepSeek HTTP %s", resp.status_code)
            return (
                Explanation(
                    **{
                        **build_template_explanation(
                            verdict_label, hostname, evidence, unknowns
                        ).model_dump(),
                        "note": f"{fallback_note}（HTTP {resp.status_code}）",
                    }
                ),
                f"DeepSeek 返回 HTTP {resp.status_code}",
            )
        data: dict[str, Any] = resp.json()
        raw = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        raw = (raw or "").strip()

        parsed = _parse_llm_json(raw)
        summary = ""
        if parsed:
            s = parsed.get("summary")
            if isinstance(s, str) and s.strip():
                summary = s.strip()
        if parsed and summary:
            fields = _coerce_explanation_fields(parsed)
            return (
                Explanation(
                    text=summary,
                    provider="deepseek",
                    **fields,
                ),
                None,
            )
        # JSON 解析失败或缺少 summary → 降级模板
        logger.warning("DeepSeek 输出无法解析为结构化 JSON，降级模板")
        return (
            Explanation(
                **{
                    **build_template_explanation(
                        verdict_label, hostname, evidence, unknowns
                    ).model_dump(),
                    "note": f"{fallback_note}（输出无法解析为 JSON）",
                }
            ),
            "DeepSeek 输出无法解析为结构化 JSON",
        )
    except Exception as exc:  # 网络/超时/解析等一律降级
        logger.warning("DeepSeek 调用异常: %s", exc)
        return (
            Explanation(
                **{
                    **build_template_explanation(
                        verdict_label, hostname, evidence, unknowns
                    ).model_dump(),
                    "note": f"{fallback_note}（{type(exc).__name__}）",
                }
            ),
            f"DeepSeek 调用异常：{type(exc).__name__}",
        )
    finally:
        if own_client:
            await client.aclose()
