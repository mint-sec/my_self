"""Tier 2b：RDAP 域名注册信息被动信号（免费、无密钥、不接触目标服务器）。

原理：查询域名注册事件，提取"域名注册至今的天数"：
- 注册 < 30 天的新域名：钓鱼/恶意网站的统计性强信号（可信度中等）；
- 注册时间查不到（部分 TLD 的 RDAP 服务缺失，如部分国家代码 TLD）：
  归入 unknowns，不作判定；
- RDAP 请求失败/超时：信号缺失，不影响主流程。

双端点容错（V4-9，2026-10 实测驱动）：
- 首选聚合端点 rdap.org（302 跳注册局）；其架在 Cloudflare CDN 上，
  国内直连网络可能被墙（TLS 握手 reset）；
- 失败时按 TLD 直连注册局 RDAP（verisign.com/.net/.cc/.tv、
  publicinterestregistry.org/.org、identitydigital.services/.info 等），
  实测国内直连 0.4~0.7s 稳定可达；
- 两路都失败才报 error（诚实降级）。

隐私特点：RDAP 查询同样不接触被检测网站的服务器，仅查询公共注册数据。
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from app.providers.base import BaseProvider, ProviderError, ProviderResult
from app.url_utils import NormalizedUrl

logger = logging.getLogger(__name__)

RDAP_BASE = "https://rdap.org"
NEW_DOMAIN_DAYS = 30  # 注册不足该天数视为"新域名"信号

# 注册局直连端点（聚合器不可达时的 fallback，按后缀路由）。
#
# ⚠️ 本表必须与 IANA 权威引导文件 https://data.iana.org/rdap/dns.json 保持一致。
# 2026-10-28 实测发现旧表大面积错误，且错误方式很隐蔽：
#   - "top"/"live"/"me" 用的 rdap.nic.top / rdap.nic.live / rdap.nic.me 根本不存在
#     （境内 DNS 直接解析失败）→ .top/.live 的注册年龄信号全灭；
#   - "info"/"xyz"/"app"/"dev"/"tv"/"cc" 用错路径，注册局返回 404，
#     而本模块把 404 当作"注册局无此域名" → 会产生**错误证据**。
#     实证：abc.xyz（真实存在）经旧地址返回 404，经 IANA 地址返回 200 + 注册时间。
# 因此本表只收录 IANA bootstrap 里有记录的 TLD，并逐个用真实域名验证过。
# io/me/cn/co/de/jp/ru 等 ccTLD 未收录（注册局不提供 RDAP），走聚合器主路径即可。
REGISTRY_RDAP: dict[str, str] = {
    # Verisign
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "cc": "https://tld-rdap.verisign.com/cc/v1/",
    "tv": "https://rdap.nic.tv/",
    "name": "https://tld-rdap.verisign.com/name/v1/",
    # PIR
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    # Identity Digital（info/live/io/ltd/group/pro/mobi/asia 共用同一端点）
    "info": "https://rdap.identitydigital.services/rdap/",
    "live": "https://rdap.identitydigital.services/rdap/",
    "io": "https://rdap.identitydigital.services/rdap/",
    "ltd": "https://rdap.identitydigital.services/rdap/",
    "group": "https://rdap.identitydigital.services/rdap/",
    "pro": "https://rdap.identitydigital.services/rdap/",
    "mobi": "https://rdap.identitydigital.services/rdap/",
    "asia": "https://rdap.identitydigital.services/rdap/",
    # CentralNic / Radix / 其他 gTLD 注册局
    "xyz": "https://rdap.centralnic.com/xyz/",
    "icu": "https://rdap.centralnic.com/icu/",
    "sbs": "https://rdap.centralnic.com/sbs/",
    "cyou": "https://rdap.centralnic.com/cyou/",
    "top": "https://rdap.zdnsgtld.com/top/",
    "online": "https://rdap.radix.host/rdap/",
    "site": "https://rdap.radix.host/rdap/",
    "store": "https://rdap.radix.host/rdap/",
    "tech": "https://rdap.radix.host/rdap/",
    "shop": "https://rdap.gmoregistry.net/rdap/",
    "club": "https://rdap.nic.club/",
    "vip": "https://rdap.nic.vip/",
    "biz": "https://rdap.nic.biz/",
    "xxx": "https://rdap.nic.xxx/",
    "link": "https://rdap.uniregistry.net/rdap/",
    "click": "https://rdap.registry.click/rdap/",
    # Google Registry（app/dev）
    "app": "https://pubapi.registry.google/rdap/",
    "dev": "https://pubapi.registry.google/rdap/",
    # ccTLD（仅收录 IANA bootstrap 中确有 RDAP 的）
    "uk": "https://rdap.nominet.uk/uk/",
    "in": "https://rdap.nixiregistry.in/rdap/",
    "br": "https://rdap.registro.br/",
    "au": "https://rdap.cctld.au/rdap/",
    "fr": "https://rdap.nic.fr/",
    "nl": "https://rdap.sidn.nl/",
    "pl": "https://rdap.dns.pl/",
    "fi": "https://rdap.fi/rdap/rdap/",
    "kr": "https://rdap.nic.or.kr/",
    "tw": "https://ccrdap.twnic.tw/tw/",
    "sg": "https://rdap.sgnic.sg/rdap/",
}


def registry_url(base: str, domain: str) -> str:
    """把注册局基地址与域名拼成查询 URL（统一补一个斜杠，避免 // 或漏斜杠）。

    基地址有的带尾斜杠（IANA 风格）、有的不带，历史表里两种混用；
    统一在这里处理，调用方不必关心。
    """
    return f"{base.rstrip('/')}/domain/{domain}"


def extract_registration_date(rdap_payload: dict) -> datetime | None:
    """从 RDAP 响应中提取注册时间。"""
    events = rdap_payload.get("events") or []
    for ev in events:
        if isinstance(ev, dict) and ev.get("eventAction") == "registration":
            raw = ev.get("eventDate")
            if not raw:
                continue
            try:
                return datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
    return None


class RdapProvider(BaseProvider):
    """查询域名注册年龄的被动信号 Provider（聚合器 + 注册局直连容错）。"""

    name = "rdap"

    def __init__(
        self,
        timeout: float = 6.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._timeout = httpx.Timeout(timeout)
        self._transport = transport
        self._client = client
        self._own_client = client is None

    def _get_client(self) -> httpx.AsyncClient:
        """聚合器客户端（带重定向跳注册局）。"""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=RDAP_BASE,
                timeout=self._timeout,
                follow_redirects=True,  # rdap.org 会 302 到具体注册局的 RDAP 服务
                transport=self._transport,
            )
        return self._client

    def _get_registry_client(self) -> httpx.AsyncClient:
        """注册局直连客户端（独立实例，无 base_url 逐端点拼 URL）。"""
        if not hasattr(self, "_registry_client") or self._registry_client is None \
                or self._registry_client.is_closed:
            self._registry_client = httpx.AsyncClient(
                timeout=self._timeout,
                follow_redirects=True,
                transport=self._transport,
            )
        return self._registry_client

    async def _fetch(self, domain: str) -> httpx.Response | None:
        """依次尝试聚合器与注册局直连；全失败返回 None。"""
        # 1) 聚合端点（rdap.org 302 → 注册局）
        try:
            resp = await self._get_client().get(f"/domain/{domain}")
            if resp.status_code in (200, 404):
                return resp
            # 其他状态码（5xx 等）→ 尝试注册局直连
        except httpx.HTTPError:
            pass  # 网络失败（被墙/超时）→ 尝试注册局直连

        # 2) 注册局直连（按 TLD 路由；无映射的 TLD 直接放弃此路）
        tld = domain.rsplit(".", 1)[-1].lower()
        base = REGISTRY_RDAP.get(tld)
        if not base:
            return None
        try:
            return await self._get_registry_client().get(registry_url(base, domain))
        except httpx.HTTPError:
            return None

    async def lookup_url(self, nu: NormalizedUrl) -> ProviderResult:
        if nu.is_ip:
            return ProviderResult(status="skipped", notes=["IP 无注册信息可查"])

        # 取"注册主体"：取最后两个标签（对 edu.cn/gov.cn 等三段公共后缀不够精确，
        # 但作为注册年龄信号足够——查询对象是被检测域名本身会更准）
        labels = nu.labels
        if len(labels) < 2:
            return ProviderResult(status="skipped", notes=["主机名层级不足"])
        # 优先查完整主机名不行（多为子域无 RDAP），查其"注册域"近似值
        # 用倒数两个标签；对 com.cn 等三段后缀尝试倒数三个
        candidate = ".".join(labels[-2:])
        if len(labels) >= 3 and labels[-2] in (
            "com", "net", "org", "gov", "edu", "ac"
        ) and len(labels[-1]) == 2:
            # xxx.com.cn 形态
            candidate = ".".join(labels[-3:])

        resp = await self._fetch(candidate)
        if resp is None:
            return ProviderResult(
                status="error",
                error=ProviderError(
                    "rdap_unavailable",
                    "RDAP 查询失败（聚合端点与注册局直连均不可达），注册年龄信号缺失",
                ),
            )

        if resp.status_code == 404:
            # data.not_found 是结构化标志：注册局无该域名记录
            # （与"RDAP 有响应但缺注册时间"的 no_report 区分，供工作流硬规则使用）
            return ProviderResult(
                status="no_report",
                notes=["注册局无该域名 RDAP 记录"],
                data={"not_found": True},
            )

        if resp.status_code != 200:
            return ProviderResult(
                status="error",
                error=ProviderError(
                    "rdap_error", f"RDAP 服务返回 HTTP {resp.status_code}，注册年龄信号缺失"
                ),
            )

        try:
            payload = resp.json()
        except ValueError:
            return ProviderResult(
                status="error",
                error=ProviderError("rdap_parse_failed", "RDAP 返回内容无法解析"),
            )

        reg_date = extract_registration_date(payload)
        if reg_date is None:
            return ProviderResult(
                status="no_report",
                notes=["RDAP 有响应但未包含注册时间（部分注册局数据不全）"],
            )

        # 处理无时区的时间串
        if reg_date.tzinfo is None:
            reg_date = reg_date.replace(tzinfo=timezone.utc)

        age_days = (datetime.now(timezone.utc) - reg_date).total_seconds() / 86400
        return ProviderResult(
            status="ok",
            data={
                "registered_domain": candidate,
                "registration_date": reg_date.isoformat(),
                "age_days": round(age_days, 1),
                "is_new": age_days < NEW_DOMAIN_DAYS,
            },
        )

    async def aclose(self) -> None:
        for attr in ("_client", "_registry_client"):
            client = getattr(self, attr, None)
            if self._own_client and client is not None and not client.is_closed:
                await client.aclose()
