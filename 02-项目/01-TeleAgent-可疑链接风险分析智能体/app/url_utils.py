"""URL 校验与规范化（工作流步骤二）。

设计要点：
- 仅接受 http/https；裸域名自动补 https://（并记录说明）。
- 拒绝过长、含控制字符/空格、非 http(s) 协议、缺少主机名等明显非法输入。
- 主机名统一转小写；非 ASCII 域名转 punycode(ACE) 表示，同时保留 unicode 形式用于展示。
- URL 中的 userinfo（user:pass@）属于可疑信号且涉及隐私：规范化时剥离，
  绝不把带凭据的 URL 发送给第三方服务。
- 片段(fragment)被剥离；路径与查询保持原样（大小写敏感）。
- url_id 采用 VirusTotal 相同的 base64url(无填充) 约定，便于本地库与 VT 查询共用。
"""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit


class UrlValidationError(ValueError):
    """输入不合法时抛出。code 用于前端区分展示，message 面向普通用户。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


MAX_URL_LENGTH = 2048

# 裸主机名（无协议）形态：example.com / example.com:8080/path?x=1
_BARE_HOST_RE = re.compile(r"^[A-Za-z0-9._\-]+(:\d{1,5})?([/?].*)?$")
# 控制字符或任意空白
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\s]")

# ---- 从整条文本（短信 / 邮件 / 聊天消息）中提取链接 ----
# 背景：用户手上是整条短信，不是干净的 URL。粘贴整条文本时应自动摘出链接，
# 而不是报「包含空格或不可见控制字符」把用户挡回去。
# 终止符含空白、引号、尖括号，以及中文全角标点（短信里链接后面常紧跟「，请查收」）。
# 注意：该片段要放进字符类 [^...]，方括号必须转义，否则 ] 会提前闭合字符类。
_TEXT_STOP = r"\s<>\"'`（）()【】\[\]《》〈〉「」『』，。；：！？、…—～"
# 带协议的链接
_TEXT_URL_RE = re.compile(rf"https?://[^{_TEXT_STOP}]+", re.IGNORECASE)
# 裸域名兜底（仅在没有带协议链接时尝试）：至少一个点 + 2~24 位字母 TLD
_TEXT_BARE_RE = re.compile(
    rf"(?<![A-Za-z0-9._%+-])"
    rf"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+[A-Za-z]{{2,24}})"
    rf"(:\d{{1,5}})?"
    rf"(/[^{_TEXT_STOP}]*)?",
)
# 提取结果尾部要剥掉的标点（中文标点已是终止符，这里主要处理英文句末标点与右括号）
_TRAILING_PUNCT = ".,;:!?'\")]}>。"


@dataclass
class NormalizedUrl:
    """规范化后的 URL 及其派生信息。"""

    raw: str
    normalized_url: str  # 规范化后用于展示/入库/外查的 URL（无 userinfo、无 fragment）
    scheme: str
    hostname: str  # ACE(punycode) 小写主机名
    hostname_unicode: str  # unicode 形式（纯 ASCII 时与 hostname 相同）
    url_id: str  # base64url(normalized_url)，去填充
    port: int | None  # 非默认端口才记录
    is_ip: bool
    has_userinfo: bool
    labels: list[str] = field(default_factory=list)  # 主机名按 "." 拆分（ACE 形式）
    notes: list[str] = field(default_factory=list)  # 规范化过程中产生的说明

    @property
    def registrable_hint(self) -> str:
        """粗略的“主域”提示（最后两个标签），仅用于展示。"""
        if len(self.labels) >= 2:
            return ".".join(self.labels[-2:])
        return self.hostname


def base64url_id(url: str) -> str:
    """与 VirusTotal API v3 一致的 URL ID：base64url 编码、去掉填充。"""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _to_ace(host: str) -> tuple[str, str]:
    """返回 (ace, unicode)。非 ASCII 主机名转为 punycode。"""
    if host.isascii():
        return host.lower(), host.lower()
    try:
        ace = host.encode("idna").decode("ascii")
        try:
            uni = ace.encode("ascii").decode("idna")
        except Exception:
            uni = host
        return ace.lower(), uni
    except Exception as exc:  # idna 编码失败（空标签等）
        raise UrlValidationError(
            "invalid_hostname", "域名格式无法解析（可能包含非法字符或空标签）"
        ) from exc


def _strip_trailing_punct(url: str) -> str:
    """剥掉提取结果末尾的句读标点（英文句号、右括号等）。"""
    while url and url[-1] in _TRAILING_PUNCT:
        url = url[:-1]
    return url


def extract_url_from_text(raw: str) -> tuple[str, str | None]:
    """从整条文本中提取第一个候选链接（短信 / 邮件 / 聊天消息正文）。

    返回 (候选链接, 提取说明 | None)：
    - 输入本身就是一个干净链接 → 原样返回，说明为 None（不产生额外 note）；
    - 从含其它文字的文本中摘出链接 → 返回摘出的链接 + 一句给用户看的说明；
    - 文本里找不到任何像链接的东西 → 原样返回，交给 normalize_url 给出标准错误。

    设计取舍：只取第一个链接。短信里出现多条链接时，第一条几乎总是攻击载荷或
    业务主链接；把多条一起查会放大配额消耗，也让报告结论无法与单条证据对应。
    """
    if not isinstance(raw, str):
        return raw, None
    s = raw.strip()

    # 已是干净链接（无空白/控制字符）：不做任何猜测，保持既有严格语义
    if s and not _CONTROL_RE.search(s):
        return raw, None

    # 1) 带协议的链接优先
    m = _TEXT_URL_RE.search(s)
    candidate = _strip_trailing_punct(m.group(0)) if m else ""
    if not candidate:
        # 2) 退而找裸域名（如「点击 example.com/login 领取」）
        m2 = _TEXT_BARE_RE.search(s)
        if m2:
            candidate = _strip_trailing_punct(m2.group(0))
            # 排除形似版本号/小数（1.2.3）与纯数字
            if not re.search(r"[A-Za-z]", m2.group(1).rsplit(".", 1)[0]):
                candidate = ""

    if not candidate or len(candidate) > MAX_URL_LENGTH:
        return raw, None

    note = (
        f"已从文本中自动提取链接「{candidate}」进行检测"
        "（原文其余文字未参与任何外部查询）"
    )
    return candidate, note


def normalize_url(raw: str) -> NormalizedUrl:
    """校验并规范化输入。非法输入抛出 UrlValidationError。"""
    if not isinstance(raw, str):
        raise UrlValidationError("invalid_input", "输入必须是文本链接")
    s = raw.strip()
    if not s:
        raise UrlValidationError("empty_input", "请输入一个链接")
    if len(s) > MAX_URL_LENGTH:
        raise UrlValidationError(
            "url_too_long", f"链接超过 {MAX_URL_LENGTH} 个字符上限，已拒绝处理"
        )
    if _CONTROL_RE.search(s):
        raise UrlValidationError(
            "invalid_characters", "链接中包含空格或不可见控制字符，已拒绝处理"
        )

    notes: list[str] = []

    # ---- 协议判断 ----
    lower_head = s.split("/", 1)[0]
    if s.lower().startswith(("http://", "https://")):
        pass
    elif "://" in lower_head:
        scheme = s.split("://", 1)[0].strip().lower()
        raise UrlValidationError(
            "unsupported_scheme",
            f"仅支持 http/https 链接，收到 “{scheme}://”。为安全起见不做其他协议处理",
        )
    elif re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", s):
        raise UrlValidationError(
            "unsupported_scheme", "仅支持 http/https 链接（例如 https://example.com）"
        )
    else:
        # 无协议：像域名的补 https://，其余拒绝
        host_part = s.split("/", 1)[0].split("?", 1)[0]
        if _BARE_HOST_RE.match(s) and "." in host_part:
            s = "https://" + s
            notes.append("输入未带协议头，已按 https:// 处理")
        else:
            raise UrlValidationError(
                "invalid_url", "无法识别的链接格式，请输入 http:// 或 https:// 开头的完整链接"
            )

    try:
        parts = urlsplit(s)
    except ValueError as exc:
        raise UrlValidationError("invalid_url", "链接格式无法解析") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):  # 理论上前面已拦截，双保险
        raise UrlValidationError("unsupported_scheme", "仅支持 http/https 链接")

    host_raw = parts.hostname or ""
    if not host_raw:
        raise UrlValidationError("invalid_url", "链接缺少主机名（域名），无法检测")

    try:
        port = parts.port
    except ValueError as exc:
        raise UrlValidationError("invalid_port", "链接中的端口号无效") from exc

    has_userinfo = bool(parts.username or parts.password)
    if has_userinfo:
        # 剥离 userinfo：既属于可疑信号，也避免把凭据外发给第三方
        notes.append("链接中嵌入的用户名/密码已从检测请求中剥离")

    ace, uni = _to_ace(host_raw)

    # IP 字面量判断
    try:
        ipaddress.ip_address(ace)
        is_ip = True
    except ValueError:
        is_ip = False

    # 默认端口不写入规范化形式
    effective_port: int | None = None
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        effective_port = port
        notes.append(f"链接使用了非默认端口 {port}")

    netloc = ace if effective_port is None else f"{ace}:{effective_port}"
    normalized = urlunsplit((scheme, netloc, parts.path, parts.query, ""))

    labels = [lb for lb in ace.split(".") if lb]

    return NormalizedUrl(
        raw=raw,
        normalized_url=normalized,
        scheme=scheme,
        hostname=ace,
        hostname_unicode=uni,
        url_id=base64url_id(normalized),
        port=effective_port,
        is_ip=is_ip,
        has_userinfo=has_userinfo,
        labels=labels,
        notes=notes,
    )
