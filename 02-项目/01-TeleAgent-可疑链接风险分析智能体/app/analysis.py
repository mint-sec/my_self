"""本地域名/链接特征分析（工作流步骤五）。

原则（方案第 6 节）：
- 只做“信号”识别，任何字符串特征都不直接等于恶意；
- 品牌仿冒对比仅基于内置的、可核对的官方域名表；
- 所有信号都附带通俗解释，方便普通用户理解“为什么可疑”。
"""

from __future__ import annotations

import re
import unicodedata

from app.schemas import Evidence
from app.url_utils import NormalizedUrl

# ---------------- 品牌官方域名表（可核对来源见 README） ----------------
# token -> (展示名, 官方域名列表)
BRANDS: dict[str, tuple[str, list[str]]] = {
    "google": ("Google", ["google.com", "google.cn"]),
    "youtube": ("YouTube", ["youtube.com"]),
    "facebook": ("Facebook", ["facebook.com"]),
    "instagram": ("Instagram", ["instagram.com"]),
    "whatsapp": ("WhatsApp", ["whatsapp.com"]),
    "twitter": ("Twitter/X", ["twitter.com", "x.com"]),
    "apple": ("苹果 Apple", ["apple.com", "icloud.com"]),
    "icloud": ("iCloud", ["icloud.com"]),
    "microsoft": ("微软 Microsoft", ["microsoft.com", "live.com", "office.com"]),
    "outlook": ("Outlook", ["outlook.com", "live.com"]),
    "linkedin": ("LinkedIn", ["linkedin.com"]),
    "amazon": ("亚马逊", ["amazon.com", "amazon.cn"]),
    "paypal": ("PayPal", ["paypal.com"]),
    "netflix": ("Netflix", ["netflix.com"]),
    "baidu": ("百度", ["baidu.com"]),
    "qq": ("腾讯 QQ", ["qq.com", "tencent.com"]),
    "weixin": ("微信", ["weixin.qq.com", "wechat.com"]),
    "wechat": ("微信", ["wechat.com", "weixin.qq.com"]),
    "tencent": ("腾讯", ["tencent.com", "qq.com"]),
    "alipay": ("支付宝", ["alipay.com"]),
    "taobao": ("淘宝", ["taobao.com"]),
    "tmall": ("天猫", ["tmall.com"]),
    "alibaba": ("阿里巴巴", ["alibaba.com", "1688.com"]),
    "aliyun": ("阿里云", ["aliyun.com"]),
    "jd": ("京东", ["jd.com"]),
    "163": ("网易", ["163.com", "126.com"]),
    "douyin": ("抖音", ["douyin.com"]),
    "suning": ("苏宁易购", ["suning.com"]),
    "meituan": ("美团", ["meituan.com"]),
    "pinduoduo": ("拼多多", ["pinduoduo.com"]),
    "icbc": ("工商银行", ["icbc.com.cn"]),
    "ccb": ("建设银行", ["ccb.com"]),
    "boc": ("中国银行", ["boc.cn", "bankofchina.com"]),
    "abchina": ("农业银行", ["abchina.com"]),
    "cmb": ("招商银行", ["cmbchina.com"]),
    "psbc": ("邮储银行", ["psbc.com"]),
    "hsbc": ("汇丰银行", ["hsbc.com", "hsbc.com.cn"]),
    "unionpay": ("银联", ["unionpay.com", "chinapay.com"]),
}

# 常被滥用的顶级域名（统计信号，非判定依据）
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "icu",
    "cyou", "sbs", "rest", "live", "work", "bar", "cam", "zip", "mov",
}

# 短链接服务
SHORTENER_DOMAINS = {
    "bit.ly", "t.co", "tinyurl.com", "is.gd", "goo.gl", "ow.ly", "s.id",
    "shorturl.at", "cutt.ly", "rb.gy", "rebrand.ly", "buff.ly", "v.gd",
    "tiny.cc", "bit.do",
}

# 钓鱼路径高频词（仅信息提示）
PATH_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "account", "secure", "update",
    "confirm", "billing", "password", "wallet", "unlock", "suspend",
    "validate", "identity",
)

# 同形异义字符映射（西里尔/希腊字母与数字 → ASCII）
_CONFUSABLE_MAP = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "b", "7": "t",
    "8": "b", "9": "g", "|": "l", "!": "i",
    # 西里尔字母
    "а": "a", "е": "e", "о": "o", "с": "c", "р": "p", "х": "x", "у": "y",
    "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "ӏ": "l",  # U+04CF 西里尔长音符，形似 l
    "і": "i",  # U+0456 西里尔 i
    "ј": "j",  # U+0458 西里尔 j
    "ѕ": "s",  # U+0455 西里尔 dze
    # 希腊字母
    "ι": "i", "ν": "v", "ο": "o", "α": "a", "β": "b", "ε": "e",
    "ζ": "z", "κ": "k", "μ": "u", "ρ": "p", "τ": "t", "χ": "x",
}


def skeleton(s: str) -> str:
    """把字符串“骨架化”：消除常见同形异义混淆后的小写字母序列。"""
    s = unicodedata.normalize("NFKC", s).lower()
    s = s.replace("rn", "m")
    s = s.translate(str.maketrans(_CONFUSABLE_MAP))
    return "".join(ch for ch in s if ch.isascii() and ch.isalnum())


def _host_is_official(host: str, officials: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in officials)


def _find_brand_mentions(nu: NormalizedUrl) -> list[dict]:
    """在主机名标签中寻找品牌 token（精确或骨架级匹配）。"""
    return _mentions_from_labels(nu.labels)


def _mentions_from_labels(labels: list[str]) -> list[dict]:
    """在一组域名标签中寻找品牌 token（可传入 punycode 解码后的标签）。"""
    mentions: list[dict] = []
    effective = labels[:-1] if len(labels) > 1 else labels  # 跳过纯 TLD 标签
    for label in effective:
        tokens = [t for t in re.split(r"[-_]", label) if t] + [label]
        for token in tokens:
            matched = None
            for key, (name, officials) in BRANDS.items():
                if token == key:
                    matched = (key, name, officials, "包含品牌字样")
                    break
                if skeleton(token) == skeleton(key) and token != key:
                    matched = (key, name, officials, "与品牌字样高度相似（疑似字形仿冒）")
                    break
            if matched:
                key, name, officials, how = matched
                # 去重：同一品牌只记一次
                if not any(m["key"] == key for m in mentions):
                    mentions.append({
                        "key": key, "name": name, "officials": officials,
                        "how": how, "token": token, "label": label,
                    })
                break  # 一个 token 只归属一个品牌
    return mentions


def _decode_punycode_labels(nu: NormalizedUrl) -> tuple[list[str], bool]:
    """尝试解码所有 xn-- 标签。返回 (解码结果列表, 是否全部成功)。"""
    decoded: list[str] = []
    ok = True
    for lb in nu.labels:
        if lb.startswith("xn--"):
            try:
                decoded.append(lb.encode("ascii").decode("idna"))
            except Exception:
                ok = False
                decoded.append(lb)
        else:
            decoded.append(lb)
    return decoded, ok


def analyze_domain(nu: NormalizedUrl) -> tuple[list[Evidence], list[str]]:
    """返回 (信号证据列表, 未知项列表)。只产生信号，不做恶意判定。"""

    evidence: list[Evidence] = []
    unknowns: list[str] = []

    # ---- 品牌仿冒对比（仅基于内置官方域名表） ----
    for m in _find_brand_mentions(nu):
        officials_str = "、".join(m["officials"][:3])
        if _host_is_official(nu.hostname, m["officials"]):
            evidence.append(Evidence(
                id=f"heur:brand-ok:{m['key']}",
                category="positive",
                source="heuristics:brand_table",
                title=f"域名属于 {m['name']} 官方域名体系",
                detail=f"当前域名与 {m['name']} 官方域名（{officials_str}）一致或为其子域名。",
                observed=nu.hostname,
            ))
        else:
            strong = "疑似" in m["how"]
            evidence.append(Evidence(
                id=f"heur:brand-lookalike:{m['key']}",
                category="suspicious_signal",
                source="heuristics:brand_table",
                title=f"包含 {m['name']} 相关字样，但域名不属于其官方域名",
                detail=(
                    f"主机名中的“{m['token']}”{m['how']}，而 {m['name']} 的官方域名是"
                    f" {officials_str}。当前域名 {nu.hostname} 不在其官方域名体系内"
                    + ("，且使用了外形高度相似的字符，符合域名仿冒的常见特征。"
                       if strong else "。这只是一个可疑信号：也可能是巧合或合法的第三方页面。")
                ),
                observed=nu.hostname_unicode or nu.hostname,
            ))

    # ---- IDN / punycode ----
    has_punycode = any(lb.startswith("xn--") for lb in nu.labels)
    if has_punycode:
        decoded, ok = _decode_punycode_labels(nu)
        decoded_host = ".".join(decoded)
        if ok:
            # 解码后再做品牌对比：同形异义仿冒（如 аpple）只有解码后才能看出品牌字样
            seen_brands = {m["key"] for m in _find_brand_mentions(nu)}
            for m in _mentions_from_labels(decoded):
                if m["key"] in seen_brands or _host_is_official(nu.hostname, m["officials"]):
                    continue
                officials_str = "、".join(m["officials"][:3])
                evidence.append(Evidence(
                    id=f"heur:brand-lookalike:{m['key']}",
                    category="suspicious_signal",
                    source="heuristics:idn_brand_table",
                    title=f"域名解码后包含与 {m['name']} 高度相似的字样",
                    detail=(
                        f"该域名实际显示为“{decoded_host}”，其中“{m['token']}”与"
                        f"{m['name']}（官方域名 {officials_str}）的字样高度相似但并非官方域名，"
                        "属于典型的同形异义仿冒手法，肉眼极难分辨。"
                    ),
                    observed=decoded_host,
                ))
        if not ok:
            unknowns.append("域名包含无法解码的 punycode 标签，实际字符无法确认")
            evidence.append(Evidence(
                id="heur:punycode-undecodable",
                category="suspicious_signal",
                source="heuristics:idn",
                title="域名包含无法解析的国际化编码片段",
                detail="域名使用了 xn-- 编码但解码失败，普通用户无法辨认其真实字符，风险不明。",
                observed=nu.hostname,
            ))
        else:
            non_ascii = [c for c in decoded_host if not c.isascii()]
            confusables = [c for c in non_ascii if c in _CONFUSABLE_MAP]
            if confusables:
                evidence.append(Evidence(
                    id="heur:idn-homoglyph",
                    category="suspicious_signal",
                    source="heuristics:idn",
                    title="域名使用与普通字母外形相同的特殊字符（同形异义）",
                    detail=(
                        f"该域名实际显示为“{decoded_host}”，其中包含与 ASCII 字母外观"
                        "几乎相同的外文字符。这类手法常用于仿冒知名网站，肉眼难以分辨。"
                    ),
                    observed=decoded_host,
                ))
            elif non_ascii:
                evidence.append(Evidence(
                    id="heur:idn-foreign",
                    category="informational",
                    source="heuristics:idn",
                    title="域名为国际化域名（含非英文字符）",
                    detail=f"该域名实际显示为“{decoded_host}”。国际化域名本身是正常技术，"
                           "但普通用户应仔细确认实际字符是否是自己想访问的网站。",
                    observed=decoded_host,
                ))

    # ---- 可疑 TLD ----
    if len(nu.labels) >= 2 and nu.labels[-1] in SUSPICIOUS_TLDS:
        tld = nu.labels[-1]
        evidence.append(Evidence(
            id="heur:tld",
            category="suspicious_signal",
            source="heuristics:tld_stats",
            title=f"使用常被滥用的顶级域名 .{tld}",
            detail=f".{tld} 是钓鱼/恶意网站统计上出现频率较高的顶级域名。"
                   "这只是统计信号，不代表使用该后缀的网站必然有问题。",
            observed=f".{tld}",
        ))

    # ---- 短链接 ----
    host = nu.hostname
    if any(host == s or host.endswith("." + s) for s in SHORTENER_DOMAINS):
        evidence.append(Evidence(
            id="heur:shortener",
            category="informational",
            source="heuristics:shortener_table",
            title="这是一个短链接",
            detail="短链接会隐藏真实目标地址。本次检测不会跟踪跳转（避免访问未知网页），"
                   "因此无法直接判断其最终指向。",
            observed=host,
        ))
        unknowns.append("短链接的最终目标地址未知（未跟踪跳转）")

    # ---- IP 直连 ----
    if nu.is_ip:
        evidence.append(Evidence(
            id="heur:ip-host",
            category="suspicious_signal",
            source="heuristics:structure",
            title="直接使用 IP 地址访问网站",
            detail="正常网站几乎都使用域名。直接用 IP 访问常见于规避域名信誉检测的手法，"
                   "也可能用于内网/本机地址，请确认来源是否可信。",
            observed=host,
        ))

    # ---- URL 内嵌凭据 ----
    if nu.has_userinfo:
        evidence.append(Evidence(
            id="heur:userinfo",
            category="suspicious_signal",
            source="heuristics:structure",
            title="链接中嵌有用户名/密码（user:pass@ 形式）",
            detail="在 URL 中携带凭据是非常罕见的做法，常见于钓鱼诱饵或攻击载荷。"
                   "出于隐私保护，本系统已将凭据剥离后才进行外部查询。",
            observed=nu.normalized_url,
        ))

    # ---- HTTP 明文 ----
    if nu.scheme == "http":
        evidence.append(Evidence(
            id="heur:http",
            category="informational",
            source="heuristics:scheme",
            title="使用 HTTP 明文协议",
            detail="HTTP 本身不代表恶意（大量正常网站仍用 HTTP），但明文传输下"
                   "任何要求输入账号、密码或验证码的页面都不应信任，且内容可被中途篡改。",
            observed=nu.scheme + "://",
        ))

    # ---- 结构异常 ----
    if len(nu.labels) >= 6:
        evidence.append(Evidence(
            id="heur:deep-subdomains",
            category="suspicious_signal",
            source="heuristics:structure",
            title=f"子域名层级异常深（{len(nu.labels)} 层）",
            detail="过深的子域名层级常被用于把关键词塞进域名（如 login.verify.account.xxx.example.com），"
                   "是钓鱼页面的常见构造方式，但并非确凿证据。",
            observed=host,
        ))
    hyphens = host.count("-")
    if hyphens >= 4:
        evidence.append(Evidence(
            id="heur:many-hyphens",
            category="suspicious_signal",
            source="heuristics:structure",
            title=f"域名中连字符过多（{hyphens} 个）",
            detail="大量连字符常用于拼接“品牌-verify-login”类关键词组合，是钓鱼域名的一种统计特征。",
            observed=host,
        ))

    # ---- 路径关键词（仅信息提示） ----
    path_lower = (nu.normalized_url.split("//", 1)[-1]).lower()
    found_kw = [kw for kw in PATH_KEYWORDS if kw in path_lower]
    if found_kw:
        evidence.append(Evidence(
            id="heur:path-keywords",
            category="informational",
            source="heuristics:path",
            title="链接路径包含账号/验证类关键词",
            detail=f"路径中出现：{('、'.join(found_kw[:6]))}。这类词在钓鱼页面中高频出现，"
                   "但正常网站的登录页同样使用这些词，需结合其他证据判断。",
            observed="、".join(found_kw[:6]),
        ))

    # ---- 端口 ----
    if nu.port is not None:
        evidence.append(Evidence(
            id="heur:nonstandard-port",
            category="informational",
            source="heuristics:structure",
            title=f"使用非默认端口 {nu.port}",
            detail="常规网站几乎不使用特殊端口。这本身不是恶意证据，但会提高伪装成本，值得留意。",
            observed=f":{nu.port}",
        ))

    return evidence, unknowns
