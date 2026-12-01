"""固定测试集（方案第 2 节必须项 10 / 第 8 节验收项）。

覆盖类别：正常、可疑、已知恶意、异常输入、无报告、超时、限流、服务失败、
密钥未配置、过期记录、来源不可信记录。
每条用例可重复运行，pytest -v 会逐条记录实际结果。
"""

from __future__ import annotations

import time

from app.providers.base import BaseProvider, ProviderResult, ProviderError


class FakeProvider(BaseProvider):
    """按预设返回结果的假 Provider：可控、可断言调用次数。"""

    name = "fake"

    def __init__(self, result: ProviderResult) -> None:
        self.result = result
        self.calls = 0

    async def lookup_url(self, nu) -> ProviderResult:  # noqa: ANN001
        self.calls += 1
        return self.result


# ---- Cloudflare 安全 DNS 被动信号模式 ----
CF_MODES: dict[str, dict] = {
    "blocked": {
        "status": "ok",
        "data": {"signal": "security_blocked", "normal_status": 0, "security_status": 3},
    },
    "no_block": {
        "status": "ok",
        "data": {"signal": "no_block", "normal_status": 0, "security_status": 0},
    },
    # V3-1a：双 DNS 均 NXDOMAIN → 结构化域名不存在信号（硬规则输入）
    "nxdomain": {
        "status": "ok",
        "data": {"signal": "nxdomain", "normal_status": 3, "security_status": 3},
    },
    "no_report": {"status": "no_report", "notes": ["域名在两个 DNS 均无解析"]},
    "error": {"error": ("doh_unavailable", "Cloudflare DNS 查询失败")},
}

# ---- RDAP 域名年龄被动信号模式 ----
RDAP_MODES: dict[str, dict] = {
    "new": {
        "status": "ok",
        "data": {
            "registered_domain": "fresh-domain-test.org",
            "registration_date": "2026-10-18T00:00:00+00:00",
            "age_days": 5.0,
            "is_new": True,
        },
    },
    "aged": {
        "status": "ok",
        "data": {
            "registered_domain": "aged-domain-test.org",
            "registration_date": "2018-06-01T00:00:00+00:00",
            "age_days": 3000.0,
            "is_new": False,
        },
    },
    "no_report": {
        "status": "no_report",
        "notes": ["注册局无该域名 RDAP 记录"],
        # 结构化标志：注册局 404（域名不存在）——与“有响应但缺注册时间”区分
        "data": {"not_found": True},
    },
    "no_registration": {
        "status": "no_report",
        "notes": ["RDAP 有响应但未包含注册时间（部分注册局数据不全）"],
    },
    "error": {"error": ("rdap_unavailable", "RDAP 查询失败")},
}


# ---- urlscan Provider 行为模式（集成测试用；干净报告走 test_urlscan 的完整 payload） ----
URLSCAN_MODES: dict[str, dict] = {
    # 覆盖期内无该 URL 的扫描记录
    "no_report": {"status": "no_report", "notes": ["覆盖期内无该 URL 的扫描记录"]},
    # 查询失败
    "error": {"error": ("urlscan_unavailable", "urlscan 查询失败")},
}


def vt_payload(
    malicious: int = 0,
    suspicious: int = 0,
    reputable_engines: list[str] | None = None,
    harmless: int = 70,
    undetected: int = 10,
    has_engines: bool = True,
    votes: dict | None = None,
    age_days: float = 0.0,
) -> dict:
    """构造与 VirusTotal API v3 结构一致的 URL 对象响应。"""
    engines: dict = {}
    for i in range(malicious):
        engines[f"GenericEngine{i}"] = {"category": "malicious", "method": "blacklist"}
    for name in (reputable_engines or []):
        engines[name] = {"category": "malicious", "method": "blacklist"}
    attrs: dict = {
        "url": "https://example.com/",
        "last_analysis_date": int(time.time() - age_days * 86400),
        "last_analysis_stats": {
            "harmless": harmless,
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "timeout": 0,
        },
        "total_votes": votes or {"harmless": 0, "malicious": 0},
    }
    if has_engines:
        attrs["last_analysis_results"] = engines
    return {"data": {"id": "abc", "type": "url", "attributes": attrs}}


# ---- VT Provider 行为模式（FakeProvider 按此返回） ----
VT_MODES: dict[str, dict] = {
    # 正常：干净报告
    "clean": {"status": "ok", "data": lambda: vt_payload(malicious=0)},
    # 无报告（服务可达但无该 URL 记录）
    "no_report": {"status": "no_report"},
    # 主流引擎确认恶意
    "reputable": {
        "status": "ok",
        "data": lambda: vt_payload(
            malicious=6,
            reputable_engines=["Kaspersky", "ESET-NOD32", "BitDefender"],
            votes={"malicious": 12, "harmless": 1},
        ),
    },
    # 多引擎报警但无主流厂商
    "many_engines": {"status": "ok", "data": lambda: vt_payload(malicious=4)},
    # 弱证据：1~2 个非主流引擎
    "weak": {"status": "ok", "data": lambda: vt_payload(malicious=1)},
    # 超时
    "timeout": {"error": ("timeout", "VirusTotal 查询超时")},
    # 限流
    "rate_limited": {"error": ("rate_limited", "VirusTotal 请求频率超限（429）")},
    # 服务端错误
    "service_error": {"error": ("service_error", "VirusTotal 服务端错误（HTTP 503）")},
    # 密钥未配置
    "not_configured": {"error": ("not_configured", "未配置 VIRUSTOTAL_API_KEY")},
}


# ---- 固定测试集：每条含 (名称, URL, VT 模式, 预期 verdict, 附加断言) ----
# 可选键：cf_mode / rdap_mode（被动层模式，缺省 None=未启用）、expect_vt_calls（VT 调用次数断言）
FIXED_TEST_CASES: list[dict] = [
    {
        "name": "白名单快速通道（常见域名零外查）",
        "url": "https://www.baidu.com/",
        "vt_mode": "clean",
        "expected": "no_known_threat_found",
        "expect_vt_calls": 0,
    },
    {
        "name": "白名单+http明文不走快速通道",
        "url": "http://www.baidu.com/",
        "vt_mode": "no_report",
        "expected": "no_known_threat_found",
        "expect_vt_calls": 1,
    },
    {
        "name": "白名单+可疑信号不走快速通道",
        "url": "https://user:pass@www.baidu.com/",
        "vt_mode": "clean",
        "expected": "suspicious",
        "expect_vt_calls": 1,
    },
    {
        "name": "免费托管平台+无报告",
        "url": "https://my-site-1234.vercel.app/",
        "vt_mode": "no_report",
        "expected": "no_known_threat_found",
        "expect_vt_calls": 1,
    },
    {
        "name": "正常网站+干净报告",
        "url": "https://clean-website-example.org/",
        "vt_mode": "clean",
        "expected": "no_known_threat_found",
    },
    {
        "name": "正常网站+无报告",
        "url": "https://www.example.org/about",
        "vt_mode": "no_report",
        "expected": "no_known_threat_found",
    },
    {
        "name": "本地威胁库命中（已知恶意）",
        "url": "http://bc23.primus.rcassocies.com/W_PRIMUS_WINE_PROD/SignIn",
        "vt_mode": "clean",  # 不会被调用：本地命中即跳过
        "seed_db": True,
        "expected": "malicious_evidence",
    },
    {
        "name": "VT主流引擎确认恶意",
        "url": "https://phishing-report-example.com/login",
        "vt_mode": "reputable",
        "expected": "malicious_evidence",
    },
    {
        "name": "VT多引擎报警但无主流厂商",
        "url": "https://gray-zone-site.example.com/",
        "vt_mode": "many_engines",
        "expected": "suspicious",
    },
    {
        "name": "VT弱证据（1个非主流引擎）",
        "url": "https://weak-signal-site.example.com/",
        "vt_mode": "weak",
        "expected": "inconclusive",
    },
    {
        "name": "域名仿冒信号+无报告",
        "url": "http://paypa1-secure-login.top/verify-account",
        "vt_mode": "no_report",
        "expected": "suspicious",
    },
    {
        "name": "IDN同形异义仿冒+无报告",
        "url": "https://xn--80ak6aa92e.com/login",
        "vt_mode": "no_report",
        "expected": "suspicious",
    },
    {
        "name": "短链接+无报告",
        "url": "https://bit.ly/3xYzAbC",
        "vt_mode": "no_report",
        "expected": "no_known_threat_found",
    },
    {
        "name": "DNS拦截信号+VT无报告",
        "url": "https://blocked-domain-test.org/",
        "vt_mode": "no_report",
        "cf_mode": "blocked",
        "rdap_mode": "aged",
        "expected": "suspicious",
    },
    {
        "name": "新注册域名+VT无报告",
        "url": "https://fresh-domain-test.org/",
        "vt_mode": "no_report",
        "cf_mode": "no_block",
        "rdap_mode": "new",
        "expected": "suspicious",
    },
    {
        "name": "被动层正常+VT干净",
        "url": "https://passive-clean-test.org/",
        "vt_mode": "clean",
        "cf_mode": "no_block",
        "rdap_mode": "aged",
        "expected": "no_known_threat_found",
    },
    {
        "name": "被动层失败+VT干净",
        "url": "https://passive-error-test.org/",
        "vt_mode": "clean",
        "cf_mode": "error",
        "rdap_mode": "error",
        "expected": "no_known_threat_found",
    },
    {
        "name": "干净网站+VT超时",
        "url": "https://timeout-test-site.org/",
        "vt_mode": "timeout",
        "expected": "check_failed",
    },
    {
        "name": "干净网站+VT限流",
        "url": "https://ratelimit-test-site.org/",
        "vt_mode": "rate_limited",
        "expected": "check_failed",
    },
    {
        "name": "干净网站+VT服务错误",
        "url": "https://service-error-test-site.org/",
        "vt_mode": "service_error",
        "expected": "check_failed",
    },
    {
        "name": "干净网站+密钥未配置",
        "url": "https://www.example.com/",
        "vt_mode": "not_configured",
        "expected": "check_failed",
    },
    {
        "name": "仿冒信号+VT超时（本地信号仍生效）",
        "url": "http://apple-id-verify.suspicious-site.top/login",
        "vt_mode": "timeout",
        "expected": "suspicious",
    },
    {
        "name": "过期威胁记录+无报告（不直接判定）",
        "url": "http://expired-threat.example.com/path",
        "vt_mode": "no_report",
        "seed_db_expired": True,
        "expected": "no_known_threat_found",
    },
    {
        "name": "不可信来源记录+无报告（不直接判定）",
        "url": "http://untrusted-source.example.com/path",
        "vt_mode": "no_report",
        "seed_db_untrusted": True,
        "expected": "no_known_threat_found",
    },
    {
        "name": "域名不存在硬规则（双NXDOMAIN+RDAP无记录，零配额）",
        "url": "https://this-domain-does-not-exist-zz9.com/login",
        "vt_mode": "clean",  # 不会被调用：域名不存在即跳过全部外查
        "cf_mode": "nxdomain",
        "rdap_mode": "no_report",
        "expected": "invalid_link",
        "expect_vt_calls": 0,
    },
    {
        "name": "双NXDOMAIN但RDAP有记录（不触发硬规则）",
        "url": "https://dns-nxdomain-but-registered.org/",
        "vt_mode": "no_report",
        "cf_mode": "nxdomain",
        "rdap_mode": "aged",
        "expected": "no_known_threat_found",
    },
    {
        "name": "深度检测覆盖智能体决策（可用源全查）",
        "url": "https://deep-scan-override-test.org/",
        "vt_mode": "no_report",
        "urlscan_mode": "no_report",
        "deep_scan": True,
        "expected": "no_known_threat_found",
        "expect_vt_calls": 1,
        "expect_urlscan_calls": 1,
    },
    {
        "name": "深度检测穿透白名单快速通道",
        "url": "https://www.baidu.com/",
        "vt_mode": "clean",
        "urlscan_mode": "no_report",
        "deep_scan": True,
        "expected": "no_known_threat_found",
        "expect_vt_calls": 1,
        "expect_urlscan_calls": 1,
    },
]


# 违禁表述：报告中任何文本都不得出现（方案第 5 节：不得表述为绝对安全）
FORBIDDEN_ABSOLUTE_PHRASES = ["绝对安全", "完全安全", "100%安全", "保证安全", "一定是安全的"]


def provider_for_mode(mode: str) -> FakeProvider:
    """按 VT_MODES 构造 FakeProvider。"""
    spec = VT_MODES[mode]
    if "error" in spec:
        code, message = spec["error"]
        status = "not_configured" if code == "not_configured" else "error"
        return FakeProvider(ProviderResult(status=status, error=ProviderError(code, message)))
    data = spec.get("data")
    payload = data() if callable(data) else None
    return FakeProvider(ProviderResult(status=spec["status"], data=payload))


def passive_provider_for(mode: str | None, table: dict) -> FakeProvider | None:
    """按 CF_MODES/RDAP_MODES 构造 FakeProvider；mode 为 None 时返回 None（未启用）。"""
    if mode is None:
        return None
    spec = table[mode]
    if "error" in spec:
        code, message = spec["error"]
        return FakeProvider(ProviderResult(status="error", error=ProviderError(code, message)))
    notes = spec.get("notes")
    return FakeProvider(
        ProviderResult(status=spec["status"], data=spec.get("data"), notes=list(notes or []))
    )
