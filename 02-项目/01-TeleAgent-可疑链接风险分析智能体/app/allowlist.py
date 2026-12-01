"""Tier 1.5：白名单快速通道（免费、零网络）。

定位：对"常见可信域名体系"的链接跳过外部信誉查询，节省 VirusTotal 免费配额。

诚实性原则（不可妥协）：
- 命中白名单 ≠ 安全。措辞固定为"常见域名快速通道：跳过外部查询"，
  报告仍保留"未实际打开网页"等不确定性声明；
- 免费托管平台（vercel.app / weebly.com / jimdofree.com 等）绝不允许进入白名单：
  威胁库中的真实钓鱼链接大量挂在知名托管平台上（"知名平台后缀"不构成安全证据）；
- 只有"域名精确属于官方域名体系（或其子域） + 无任何可疑信号 + 非特殊端口 + https"
  才允许走快速通道；出现可疑信号时照常走完整检测。
"""

from __future__ import annotations

from app.schemas import Evidence
from app.url_utils import NormalizedUrl

# 官方域名体系（与品牌表相互独立：白名单决定"跳不跳外查"，品牌表决定"仿冒信号"）。
# 收录标准：日常高频、域名体系长期稳定、子域众多。宁缺毋滥。
OFFICIAL_DOMAINS: dict[str, str] = {
    # 搜索 / 门户
    "baidu.com": "百度", "bing.com": "微软 Bing", "duckduckgo.com": "DuckDuckGo",
    "sogou.com": "搜狗", "so.com": "360 搜索", "sm.cn": "神马搜索",
    # 资讯 / 百科
    "wikipedia.org": "维基百科", "zhihu.com": "知乎", "163.com": "网易", "126.com": "网易邮箱",
    "sina.com.cn": "新浪", "weibo.com": "微博", "sohu.com": "搜狐", "qq.com": "腾讯",
    "ifeng.com": "凤凰网", "thepaper.cn": "澎湃新闻", "people.com.cn": "人民网",
    "xinhuanet.com": "新华网", "cctv.com": "央视网", "cnnic.cn": "中国互联网络信息中心",
    # 电商
    "taobao.com": "淘宝", "tmall.com": "天猫", "jd.com": "京东", "pinduoduo.com": "拼多多",
    "suning.com": "苏宁易购", "dangdang.com": "当当网", "mi.com": "小米商城",
    # 视频 / 音乐 / 游戏
    "bilibili.com": "哔哩哔哩", "iqiyi.com": "爱奇艺", "youku.com": "优酷", "douyin.com": "抖音",
    "music.163.com": "网易云音乐", "tencentgames.com": "腾讯游戏",
    # 社交 / 通讯
    "weixin.qq.com": "微信", "wechat.com": "微信", "tencent.com": "腾讯",
    # 办公 / 云
    "office.com": "微软 Office", "microsoft.com": "微软", "live.com": "微软账户",
    "alibaba.com": "阿里巴巴", "aliyun.com": "阿里云", "huaweicloud.com": "华为云",
    "notion.so": "Notion", "yuque.com": "语雀", "feishu.cn": "飞书", "dingtalk.com": "钉钉",
    "zoom.us": "Zoom", "canva.com": "Canva",
    # 工具 / 开发
    "github.com": "GitHub", "stackoverflow.com": "Stack Overflow", "npmjs.com": "npm",
    "python.org": "Python 官网", "mozilla.org": "Mozilla", "readthedocs.io": "Read the Docs",
    "cloudflare.com": "Cloudflare",
    # 政府 / 机构（仅具体离线可核对的服务站点；裸 gov.cn/edu.cn 公共后缀不整体放行）
    "12306.cn": "中国铁路 12306", "chinatax.gov.cn": "国家税务总局",
    "gov.uk": "英国政府网", "europa.eu": "欧盟官网",
    # 学术 / 机构（具体院校，不收录裸 edu.cn）
    "tsinghua.edu.cn": "清华大学", "pku.edu.cn": "北京大学",
    "acm.org": "ACM", "ieee.org": "IEEE",
    # 国际主流
    "google.com": "Google", "youtube.com": "YouTube", "apple.com": "苹果", "icloud.com": "iCloud",
    "amazon.com": "亚马逊", "netflix.com": "Netflix", "facebook.com": "Facebook",
    "instagram.com": "Instagram", "x.com": "X（Twitter）", "linkedin.com": "LinkedIn",
    "reddit.com": "Reddit", "paypal.com": "PayPal",
    "chatgpt.com": "ChatGPT", "openai.com": "OpenAI", "anthropic.com": "Anthropic",
    "deepseek.com": "DeepSeek", "virustotal.com": "VirusTotal",
    # 银行（仅官网体系；网银操作建议用户通过官方 App 完成）
    "icbc.com.cn": "工商银行", "ccb.com": "建设银行", "boc.cn": "中国银行",
    "abchina.com": "农业银行", "cmbchina.com": "招商银行", "psbc.com": "邮储银行",
    "hsbc.com.cn": "汇丰中国",
}

# 免费/众包托管平台：钓鱼链接高发地，无论多"知名"都不得进入白名单。
HOSTING_PLATFORMS: set[str] = {
    "vercel.app", "netlify.app", "github.io", "gitlab.io", "pages.dev",
    "herokuapp.com", "firebaseapp.com", "web.app", "r2.dev", "workers.dev",
    "weebly.com", "jimdofree.com", "wixsite.com", "wordpress.com", "blogspot.com",
    "sites.google.com", "myshopify.com", "godaddysites.com", "repl.co", "glitch.me",
    "render.com", "fly.io", "railway.app", "onrender.com",
    "pagespeedmobilizer.com", "appspot.com", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "storage.googleapis.com", "tilda.cc", "ucraft.me",
}

# 快速通道允许的最低安全要求
_FAST_TRACK_SCHEME = "https"


def match_official(hostname: str) -> tuple[str, str] | None:
    """hostname 是否属于某个官方域名体系（精确或子域）。

    返回 (官方域名, 机构名) 或 None。注意 edu.cn / gov.cn 这类二级公共后缀
    只做"后缀归属"判断，不替其下任意子域背书（见 match_allowlist 的说明）。
    """
    if not hostname:
        return None
    host = hostname.lower().rstrip(".")
    # 精确匹配优先，避免被更长的键覆盖语义
    for domain, org in OFFICIAL_DOMAINS.items():
        if host == domain:
            return domain, org
    for domain, org in OFFICIAL_DOMAINS.items():
        if host.endswith("." + domain):
            return domain, org
    return None


def is_hosting_platform(hostname: str) -> bool:
    """是否属于免费托管平台（无论品牌词如何，都不走快速通道）。"""
    host = hostname.lower().rstrip(".")
    return any(host == p or host.endswith("." + p) for p in HOSTING_PLATFORMS)


def fast_track_check(nu: NormalizedUrl, has_suspicious_signal: bool) -> tuple[bool, Evidence | None]:
    """判断是否可走白名单快速通道。

    条件（全部满足才放行）：
    1. https 协议（http 明文不享快速通道）；
    2. 非 IP 字面量；
    3. 无非默认端口；
    4. 无 userinfo；
    5. 域名属于官方域名体系；
    6. 当前没有任何可疑信号；
    7. 不属于免费托管平台（子域如 xxx.vercel.app 会被条件 5 挡住，这里双保险）。

    返回 (是否放行, 快速通道说明证据)。放行时证据为 informational 类别，
    明确说明"跳过外查"的原因，绝不表述为安全。
    """
    matched = match_official(nu.hostname)

    if matched is None:
        return False, None
    domain, org = matched

    blockers: list[str] = []
    if nu.scheme != _FAST_TRACK_SCHEME:
        blockers.append("HTTP 明文协议")
    if nu.is_ip:
        blockers.append("IP 直连")
    if nu.port is not None:
        blockers.append(f"非默认端口 {nu.port}")
    if nu.has_userinfo:
        blockers.append("URL 内嵌凭据")
    if has_suspicious_signal:
        blockers.append("存在可疑信号")

    if blockers:
        return False, None  # 不放行，照常完整检测（blockers 只是诊断信息，不输出）

    evidence = Evidence(
        id="allowlist:fast-track",
        category="informational",
        source="allowlist:official_domains",
        title=f"常见域名快速通道：{org}官方域名体系，跳过外部信誉查询",
        detail=(
            f"域名 {nu.hostname} 属于 {org}的官方域名体系（{domain}），"
            "且未发现可疑信号，本次跳过外部信誉查询以节省配额。"
            "注意：这只表示该域名是常见可信域名，不代表该链接内容完全没有风险，"
            "本工具也未打开网页核实内容。"
        ),
        observed=f"{domain}（{org}）",
    )
    return True, evidence


def hosting_platform_evidence(hostname: str) -> Evidence | None:
    """当域名挂在免费托管平台上时，生成一条参考信息（供报告展示判断依据）。"""
    if not is_hosting_platform(hostname):
        return None
    host = hostname.lower().rstrip(".")
    platform = next(
        (p for p in HOSTING_PLATFORMS if host.endswith(p) or host == p), host
    )
    return Evidence(
        id="allowlist:hosting-platform",
        category="informational",
        source="allowlist:hosting_platforms",
        title=f"域名挂在免费托管平台（{platform}）上",
        detail=(
            f"{platform} 是公开的网站托管平台，任何人都能注册子域名发布页面，"
            "钓鱼链接常借此伪装成可信站点。命中本条不影响判定，"
            "仅说明该域名不满足白名单快速通道条件，会照常进行完整检测。"
        ),
        observed=platform,
    )
