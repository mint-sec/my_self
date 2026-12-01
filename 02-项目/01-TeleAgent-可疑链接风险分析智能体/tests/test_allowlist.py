"""白名单快速通道测试（Tier 1.5）。"""

from __future__ import annotations

from app.allowlist import (
    fast_track_check,
    hosting_platform_evidence,
    is_hosting_platform,
    match_official,
)
from app.url_utils import normalize_url


class TestMatchOfficial:
    def test_exact_match(self):
        assert match_official("baidu.com") is not None
        assert match_official("baidu.com")[1] == "百度"

    def test_subdomain_match(self):
        assert match_official("accounts.google.com") == ("google.com", "Google")
        assert match_official("weixin.qq.com")[1] == "微信"

    def test_case_insensitive(self):
        assert match_official("WWW.BAIDU.COM") is not None

    def test_trailing_dot(self):
        assert match_official("www.baidu.com.") is not None

    def test_no_match_for_lookalike(self):
        # 仿冒域名不得命中白名单
        assert match_official("baidu.com.evil.top") is None       # 品牌词在中间
        assert match_official("evil-baidu.com") is None           # 前缀拼接
        assert match_official("baidu-login-verify.top") is None
        assert match_official("paypa1-secure-login.top") is None
        assert match_official("xn--80ak6aa92e.com") is None       # IDN 仿冒

    def test_bare_public_suffix_not_whitelisted(self):
        # 裸 gov.cn / edu.cn 公共后缀不得整体放行
        assert match_official("some-random.gov.cn") is None
        assert match_official("some-random.edu.cn") is None
        # 但具体站点可以
        assert match_official("chinatax.gov.cn") is not None
        assert match_official("lib.tsinghua.edu.cn") is not None


class TestHostingPlatforms:
    def test_known_platforms(self):
        assert is_hosting_platform("evil.vercel.app")
        assert is_hosting_platform("evil.jimdofree.com")
        assert is_hosting_platform("evil.pages.dev")
        assert is_hosting_platform("evil.weebly.com")

    def test_normal_domains_not_platform(self):
        assert not is_hosting_platform("baidu.com")
        assert not is_hosting_platform("example.com")

    def test_evidence_generated_for_platform(self):
        ev = hosting_platform_evidence("phish.vercel.app")
        assert ev is not None
        assert ev.category == "informational"
        assert "托管平台" in ev.title

    def test_no_evidence_for_normal(self):
        assert hosting_platform_evidence("example.com") is None


class TestFastTrack:
    def test_https_official_domain_passes(self):
        nu = normalize_url("https://www.baidu.com/")
        passed, ev = fast_track_check(nu, has_suspicious_signal=False)
        assert passed
        assert ev is not None
        assert ev.category == "informational"
        assert "快速通道" in ev.title
        # 诚实性：不得宣称安全
        assert "安全通过" not in ev.detail

    def test_http_blocks_fast_track(self):
        nu = normalize_url("http://www.baidu.com/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_suspicious_signal_blocks_fast_track(self):
        nu = normalize_url("https://www.baidu.com/")
        assert fast_track_check(nu, has_suspicious_signal=True)[0] is False

    def test_userinfo_blocks_fast_track(self):
        nu = normalize_url("https://user:pass@www.baidu.com/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_nonstandard_port_blocks_fast_track(self):
        nu = normalize_url("https://www.baidu.com:8443/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_ip_blocks_fast_track(self):
        nu = normalize_url("https://192.168.1.1/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_unknown_domain_not_fast_tracked(self):
        nu = normalize_url("https://random-unknown-site.org/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_hosting_platform_subdomain_not_fast_tracked(self):
        # 知名托管平台上的子域绝不能走快速通道（即使看似无害）
        nu = normalize_url("https://my-site.vercel.app/")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is False

    def test_whitelisted_domain_with_suspicious_path_kw_still_passes(self):
        # 路径关键词是 informational（不是 suspicious_signal），不应阻断快速通道
        nu = normalize_url("https://www.baidu.com/login")
        assert fast_track_check(nu, has_suspicious_signal=False)[0] is True
