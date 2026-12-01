"""域名/链接信号分析测试（P2 验收项）。"""

from __future__ import annotations

from app.analysis import analyze_domain, skeleton
from app.url_utils import normalize_url


def _evidence_ids(url: str) -> list[str]:
    nu = normalize_url(url)
    evidence, _unknowns = analyze_domain(nu)
    return [e.id for e in evidence]


def _categories(url: str) -> set[str]:
    nu = normalize_url(url)
    evidence, _ = analyze_domain(nu)
    return {e.category for e in evidence}


class TestSkeleton:
    def test_digit_confusables(self):
        assert skeleton("paypa1") == skeleton("paypal")
        assert skeleton("g00gle") == skeleton("google")

    def test_rn_confusable(self):
        assert skeleton("rnicrosoft") == skeleton("microsoft")

    def test_cyrillic_confusable(self):
        assert skeleton("аpple") == skeleton("apple")  # 首字母为西里尔 а

    def test_unrelated(self):
        assert skeleton("example") != skeleton("paypal")


class TestBrandSignals:
    def test_brand_lookalike(self):
        ids = _evidence_ids("http://paypa1-secure-login.top/verify-account")
        assert "heur:brand-lookalike:paypal" in ids
        assert "heur:tld" in ids  # .top
        assert "heur:path-keywords" in ids
        assert "suspicious_signal" in _categories("http://paypa1-secure-login.top/verify-account")

    def test_hyphen_brand_lookalike(self):
        ids = _evidence_ids("https://apple-id-verify.example-secure.xyz/login")
        assert "heur:brand-lookalike:apple" in ids

    def test_official_domain_is_positive(self):
        ids = _evidence_ids("https://www.baidu.com/")
        assert "heur:brand-ok:baidu" in ids
        assert "suspicious_signal" not in _categories("https://www.baidu.com/")

    def test_official_subdomain_is_positive(self):
        nu = normalize_url("https://weixin.qq.com/")
        evidence, _ = analyze_domain(nu)
        assert any(e.id == "heur:brand-ok:weixin" for e in evidence)

    def test_bank_brand_lookalike(self):
        ids = _evidence_ids("http://icbc-pay-verify.top/user/login")
        assert "heur:brand-lookalike:icbc" in ids


class TestIdnSignals:
    def test_homoglyph_punycode_brand(self):
        # xn--80ak6aa92e.com 解码后为 аpple.com（西里尔 а 仿冒 apple）
        nu = normalize_url("https://xn--80ak6aa92e.com/login")
        evidence, _ = analyze_domain(nu)
        ids = [e.id for e in evidence]
        assert "heur:idn-homoglyph" in ids
        assert "heur:brand-lookalike:apple" in ids

    def test_plain_idn_informational(self):
        nu = normalize_url("https://münchen.de/")
        evidence, _ = analyze_domain(nu)
        ids = [e.id for e in evidence]
        assert "heur:idn-foreign" in ids
        assert "heur:idn-homoglyph" not in ids


class TestStructuralSignals:
    def test_shortener(self):
        nu = normalize_url("https://bit.ly/3xYzAbC")
        evidence, unknowns = analyze_domain(nu)
        assert any(e.id == "heur:shortener" for e in evidence)
        assert any("短链接" in u for u in unknowns)

    def test_ip_host(self):
        assert "heur:ip-host" in _evidence_ids("http://192.168.10.23/admin")

    def test_userinfo(self):
        assert "heur:userinfo" in _evidence_ids("http://user:pass@example.com/")

    def test_http_informational_not_suspicious(self):
        # HTTP 只是参考信息，不得升级为可疑
        cats = _categories("http://www.example.org/page")
        assert "informational" in cats
        assert "suspicious_signal" not in cats

    def test_deep_subdomains(self):
        assert "heur:deep-subdomains" in _evidence_ids("https://a.b.c.d.e.f.example.com/")

    def test_many_hyphens(self):
        assert "heur:many-hyphens" in _evidence_ids(
            "https://secure-login-verify-account-update.example.com/"
        )

    def test_clean_url_no_suspicious(self):
        cats = _categories("https://www.example.com/about")
        assert "suspicious_signal" not in cats
