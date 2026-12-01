"""URL 校验与规范化测试（P1 验收项）。"""

from __future__ import annotations

import pytest

from app.url_utils import (
    UrlValidationError,
    base64url_id,
    extract_url_from_text,
    normalize_url,
)


class TestValidUrls:
    def test_basic_https(self):
        nu = normalize_url("https://www.baidu.com/")
        assert nu.scheme == "https"
        assert nu.hostname == "www.baidu.com"
        assert nu.normalized_url == "https://www.baidu.com/"
        assert not nu.has_userinfo
        assert not nu.is_ip

    def test_case_normalization(self):
        nu = normalize_url("  HTTPS://Example.COM/Path?Q=1  ")
        assert nu.scheme == "https"
        assert nu.hostname == "example.com"
        assert nu.normalized_url == "https://example.com/Path?Q=1"  # 路径保持原样

    def test_bare_host_gets_https(self):
        nu = normalize_url("example.com")
        assert nu.normalized_url == "https://example.com"
        assert any("https://" in n for n in nu.notes)

    def test_bare_host_with_path(self):
        nu = normalize_url("example.com/a/b?x=1")
        assert nu.normalized_url == "https://example.com/a/b?x=1"

    def test_default_port_removed(self):
        nu = normalize_url("http://example.com:80/a")
        assert nu.port is None
        assert nu.normalized_url == "http://example.com/a"

    def test_nonstandard_port_kept(self):
        nu = normalize_url("https://example.com:8443/a")
        assert nu.port == 8443
        assert nu.normalized_url == "https://example.com:8443/a"

    def test_fragment_stripped(self):
        nu = normalize_url("https://example.com/page#section")
        assert nu.normalized_url == "https://example.com/page"

    def test_userinfo_stripped_and_flagged(self):
        nu = normalize_url("https://user:pass@example.com/login")
        assert nu.has_userinfo
        assert "user" not in nu.normalized_url
        assert nu.normalized_url == "https://example.com/login"

    def test_idn_to_punycode(self):
        nu = normalize_url("https://münchen.de/")
        assert nu.hostname == "xn--mnchen-3ya.de"
        assert nu.hostname_unicode == "münchen.de"

    def test_ip_literal(self):
        nu = normalize_url("http://192.168.1.1/admin")
        assert nu.is_ip
        assert nu.hostname == "192.168.1.1"

    def test_url_id_matches_vt_convention(self):
        # 与方案验证时 curl 计算的结果一致
        nu = normalize_url("https://www.baidu.com/")
        assert nu.url_id == "aHR0cHM6Ly93d3cuYmFpZHUuY29tLw"
        assert "=" not in nu.url_id

    def test_base64url_id_helper(self):
        assert base64url_id("https://www.baidu.com/") == "aHR0cHM6Ly93d3cuYmFpZHUuY29tLw"


class TestInvalidUrls:
    @pytest.mark.parametrize("bad,code", [
        ("", "empty_input"),
        ("   ", "empty_input"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("ftp://example.com/", "unsupported_scheme"),
        ("data:text/html;base64,xxxx", "unsupported_scheme"),
        ("file:///C:/windows/win.ini", "unsupported_scheme"),
        ("mailto:someone@example.com", "unsupported_scheme"),
        ("http://", "invalid_url"),
        ("https://", "invalid_url"),
        ("justtext", "invalid_url"),
        ("http://exa mple.com/", "invalid_characters"),
        ("https://exa\tmple.com/", "invalid_characters"),
    ])
    def test_rejected(self, bad, code):
        with pytest.raises(UrlValidationError) as exc_info:
            normalize_url(bad)
        assert exc_info.value.code == code

    def test_too_long(self):
        with pytest.raises(UrlValidationError) as exc_info:
            normalize_url("https://example.com/" + "a" * 2100)
        assert exc_info.value.code == "url_too_long"

    def test_bad_port(self):
        with pytest.raises(UrlValidationError) as exc_info:
            normalize_url("https://example.com:notaport/")
        assert exc_info.value.code == "invalid_port"

    def test_non_string_rejected(self):
        with pytest.raises(UrlValidationError):
            normalize_url(12345)  # type: ignore[arg-type]


class TestTextExtraction:
    """V6-3：粘贴整条短信/邮件正文时，自动摘出其中的链接。"""

    def test_clean_url_is_untouched(self):
        """干净链接不做任何猜测，也不产生提取说明。"""
        url, note = extract_url_from_text("https://example.com/a?b=1")
        assert url == "https://example.com/a?b=1"
        assert note is None

    def test_bare_domain_is_untouched(self):
        url, note = extract_url_from_text("www.example.com/login")
        assert url == "www.example.com/login"
        assert note is None

    @pytest.mark.parametrize("text,expected", [
        # 中文短信：链接后紧跟中文标点
        ("【工商银行】您的账户异常，请登录 https://icbc-verify.top/login 核实", "https://icbc-verify.top/login"),
        ("您的包裹滞留，点击 http://sf-express.cc/x 查询，谢谢", "http://sf-express.cc/x"),
        # 英文句末句号要被剥掉
        ("Please verify at https://evil.example.com/verify.", "https://evil.example.com/verify"),
        # 全角括号包住链接
        ("（详见 https://example.com/notice）", "https://example.com/notice"),
        # 同一文本多条链接：只取第一条
        ("先看 http://a.example.com/1 再看 http://b.example.com/2", "http://a.example.com/1"),
    ])
    def test_extracts_from_text(self, text, expected):
        url, note = extract_url_from_text(text)
        assert url == expected
        assert note and expected in note

    def test_bare_domain_in_text(self):
        url, note = extract_url_from_text("点击 example.com/login 领取奖品")
        assert url == "example.com/login"
        assert note is not None

    def test_extracted_url_passes_normalization(self):
        """提取结果必须能被 normalize_url 接受——否则等于没修。"""
        for text in (
            "【顺丰】单号 SF123 已到 https://sf-express.cc/x",
            "您的包裹滞留，点击 http://example.com/track 查询",
        ):
            url, _ = extract_url_from_text(text)
            nu = normalize_url(url)
            assert nu.scheme in ("http", "https")
            assert nu.hostname

    def test_no_link_falls_back_to_normal_error(self):
        """文本里没有链接时不硬猜，交回 normalize_url 给出标准错误。"""
        url, note = extract_url_from_text("这是一条 普通短信，没有任何链接")
        assert note is None
        with pytest.raises(UrlValidationError) as exc_info:
            normalize_url(url)
        assert exc_info.value.code == "invalid_characters"

    def test_version_like_text_not_treated_as_host(self):
        """形似版本号/小数的串不能被误判成域名。"""
        url, note = extract_url_from_text("版本 1.2.3 已发布，请更新")
        assert note is None

    def test_non_string_passthrough(self):
        value, note = extract_url_from_text(12345)  # type: ignore[arg-type]
        assert value == 12345
        assert note is None
