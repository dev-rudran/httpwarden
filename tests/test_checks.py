from __future__ import annotations

from httpwarden import checks
from httpwarden.models import Severity


class TestCheckCsp:
    def test_missing_header_fails_high(self):
        finding = checks.check_csp({})
        assert finding.passed is False
        assert finding.severity == Severity.HIGH

    def test_strict_policy_passes(self):
        headers = {"Content-Security-Policy": "default-src 'self'; object-src 'none'"}
        finding = checks.check_csp(headers)
        assert finding.passed is True

    def test_unsafe_inline_fails_medium(self):
        headers = {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
        finding = checks.check_csp(headers)
        assert finding.passed is False
        assert finding.severity == Severity.MEDIUM
        assert "unsafe-inline" in finding.message

    def test_unsafe_eval_fails(self):
        headers = {"Content-Security-Policy": "script-src 'unsafe-eval'"}
        finding = checks.check_csp(headers)
        assert finding.passed is False

    def test_wildcard_source_fails(self):
        headers = {"Content-Security-Policy": "default-src *"}
        finding = checks.check_csp(headers)
        assert finding.passed is False
        assert "wildcard" in finding.message

    def test_wildcard_subdomain_is_not_flagged_as_bare_wildcard(self):
        headers = {"Content-Security-Policy": "default-src https://*.example.com"}
        finding = checks.check_csp(headers)
        assert finding.passed is True

    def test_unrelated_directive_wildcard_is_ignored(self):
        headers = {"Content-Security-Policy": "default-src 'self'; img-src *"}
        finding = checks.check_csp(headers)
        assert finding.passed is True

    def test_empty_value_treated_as_no_policy_but_present(self):
        headers = {"Content-Security-Policy": ""}
        finding = checks.check_csp(headers)
        # Present (even if empty) is treated differently from missing entirely.
        assert finding.passed is True

    def test_case_insensitive_header_lookup(self):
        headers = {"content-security-policy": "default-src 'self'"}
        finding = checks.check_csp(headers)
        assert finding.passed is True


class TestCheckHsts:
    def test_not_https_is_informational(self):
        finding = checks.check_hsts({}, is_https=False)
        assert finding.severity == Severity.INFO
        assert finding.passed is False

    def test_missing_on_https_fails_high(self):
        finding = checks.check_hsts({}, is_https=True)
        assert finding.passed is False
        assert finding.severity == Severity.HIGH

    def test_good_hsts_passes(self):
        headers = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}
        finding = checks.check_hsts(headers, is_https=True)
        assert finding.passed is True

    def test_short_max_age_fails_medium(self):
        headers = {"Strict-Transport-Security": "max-age=100; includeSubDomains"}
        finding = checks.check_hsts(headers, is_https=True)
        assert finding.passed is False
        assert finding.severity == Severity.MEDIUM

    def test_missing_subdomains_fails_low(self):
        headers = {"Strict-Transport-Security": "max-age=31536000"}
        finding = checks.check_hsts(headers, is_https=True)
        assert finding.passed is False
        assert finding.severity == Severity.LOW

    def test_malformed_max_age_treated_as_zero(self):
        headers = {"Strict-Transport-Security": "max-age=abc"}
        finding = checks.check_hsts(headers, is_https=True)
        assert finding.passed is False

    def test_missing_max_age_entirely(self):
        headers = {"Strict-Transport-Security": "includeSubDomains"}
        finding = checks.check_hsts(headers, is_https=True)
        assert finding.passed is False


class TestCheckXContentTypeOptions:
    def test_missing_fails(self):
        finding = checks.check_x_content_type_options({})
        assert finding.passed is False

    def test_nosniff_passes(self):
        finding = checks.check_x_content_type_options({"X-Content-Type-Options": "nosniff"})
        assert finding.passed is True

    def test_wrong_value_fails(self):
        finding = checks.check_x_content_type_options({"X-Content-Type-Options": "sniff"})
        assert finding.passed is False

    def test_case_and_whitespace_tolerant(self):
        finding = checks.check_x_content_type_options({"X-Content-Type-Options": " NoSniff "})
        assert finding.passed is True


class TestCheckFrameProtection:
    def test_missing_both_fails(self):
        finding = checks.check_frame_protection({})
        assert finding.passed is False

    def test_xfo_deny_passes(self):
        finding = checks.check_frame_protection({"X-Frame-Options": "DENY"})
        assert finding.passed is True

    def test_xfo_sameorigin_passes(self):
        finding = checks.check_frame_protection({"X-Frame-Options": "SAMEORIGIN"})
        assert finding.passed is True

    def test_xfo_allow_from_is_not_restrictive(self):
        finding = checks.check_frame_protection({"X-Frame-Options": "ALLOW-FROM https://x.com"})
        assert finding.passed is False

    def test_csp_frame_ancestors_passes(self):
        headers = {"Content-Security-Policy": "frame-ancestors 'none'"}
        finding = checks.check_frame_protection(headers)
        assert finding.passed is True

    def test_csp_without_frame_ancestors_and_no_xfo_fails(self):
        headers = {"Content-Security-Policy": "default-src 'self'"}
        finding = checks.check_frame_protection(headers)
        assert finding.passed is False


class TestCheckReferrerPolicy:
    def test_missing_fails(self):
        finding = checks.check_referrer_policy({})
        assert finding.passed is False

    def test_strict_origin_passes(self):
        finding = checks.check_referrer_policy(
            {"Referrer-Policy": "strict-origin-when-cross-origin"}
        )
        assert finding.passed is True

    def test_unsafe_url_fails(self):
        finding = checks.check_referrer_policy({"Referrer-Policy": "unsafe-url"})
        assert finding.passed is False

    def test_empty_value_fails(self):
        finding = checks.check_referrer_policy({"Referrer-Policy": ""})
        assert finding.passed is False


class TestCheckPermissionsPolicy:
    def test_missing_fails(self):
        finding = checks.check_permissions_policy({})
        assert finding.passed is False

    def test_present_passes(self):
        finding = checks.check_permissions_policy({"Permissions-Policy": "geolocation=()"})
        assert finding.passed is True


class TestCheckCoop:
    def test_missing_fails(self):
        assert checks.check_coop({}).passed is False

    def test_same_origin_passes(self):
        assert checks.check_coop({"Cross-Origin-Opener-Policy": "same-origin"}).passed is True

    def test_allow_popups_passes_case_insensitive_header(self):
        f = checks.check_coop({"cross-origin-opener-policy": "Same-Origin-Allow-Popups"})
        assert f.passed is True

    def test_params_are_ignored(self):
        f = checks.check_coop({"Cross-Origin-Opener-Policy": 'same-origin; report-to="coop"'})
        assert f.passed is True

    def test_unsafe_none_fails(self):
        f = checks.check_coop({"Cross-Origin-Opener-Policy": "unsafe-none"})
        assert f.passed is False
        assert "unsafe-none" in f.message

    def test_unknown_token_fails(self):
        f = checks.check_coop({"Cross-Origin-Opener-Policy": "same-site"})
        assert f.passed is False
        assert "not recognised" in f.message


class TestCheckServerLeak:
    def test_no_headers_passes(self):
        finding = checks.check_server_leak({})
        assert finding.passed is True

    def test_server_with_version_fails(self):
        finding = checks.check_server_leak({"Server": "nginx/1.18.0"})
        assert finding.passed is False

    def test_server_without_version_passes(self):
        finding = checks.check_server_leak({"Server": "nginx"})
        assert finding.passed is True

    def test_x_powered_by_always_flagged(self):
        finding = checks.check_server_leak({"X-Powered-By": "Express"})
        assert finding.passed is False

    def test_both_headers_listed_in_message(self):
        finding = checks.check_server_leak({"Server": "Apache/2.4.1", "X-Powered-By": "PHP/8.1"})
        assert "Server" in finding.message
        assert "X-Powered-By" in finding.message


class TestCheckCookies:
    def test_no_cookies_passes_informational(self):
        finding = checks.check_cookies([])
        assert finding.passed is True
        assert finding.severity == Severity.INFO

    def test_fully_flagged_cookie_passes(self):
        finding = checks.check_cookies(["id=1; Secure; HttpOnly; SameSite=Strict"])
        assert finding.passed is True

    def test_missing_secure_fails(self):
        finding = checks.check_cookies(["id=1; HttpOnly; SameSite=Strict"])
        assert finding.passed is False
        assert "Secure" in finding.message

    def test_missing_httponly_fails(self):
        finding = checks.check_cookies(["id=1; Secure; SameSite=Strict"])
        assert finding.passed is False
        assert "HttpOnly" in finding.message

    def test_missing_samesite_fails(self):
        finding = checks.check_cookies(["id=1; Secure; HttpOnly"])
        assert finding.passed is False
        assert "SameSite" in finding.message

    def test_samesite_none_without_secure_fails(self):
        finding = checks.check_cookies(["id=1; HttpOnly; SameSite=None"])
        assert finding.passed is False

    def test_multiple_cookies_one_bad_fails_overall(self):
        cookies = [
            "good=1; Secure; HttpOnly; SameSite=Strict",
            "bad=2",
        ]
        finding = checks.check_cookies(cookies)
        assert finding.passed is False
        assert "bad" in finding.message
        assert "good" not in finding.message

    def test_multiple_cookies_all_good_passes(self):
        cookies = [
            "a=1; Secure; HttpOnly; SameSite=Strict",
            "b=2; Secure; HttpOnly; SameSite=Lax",
        ]
        finding = checks.check_cookies(cookies)
        assert finding.passed is True

    def test_cookie_name_with_equals_in_value(self):
        finding = checks.check_cookies(["token=a=b=c; Secure; HttpOnly; SameSite=Strict"])
        assert finding.passed is True


class TestGetHeaderHelper:
    def test_returns_none_when_absent(self):
        assert checks._get_header({}, "X-Test") is None

    def test_case_insensitive(self):
        assert checks._get_header({"x-test": "v"}, "X-Test") == "v"


def test_referrer_policy_list_uses_last_known_token_weak():
    from httpwarden.checks import check_referrer_policy

    f = check_referrer_policy({"Referrer-Policy": "no-referrer, unsafe-url"})
    assert not f.passed


def test_referrer_policy_list_uses_last_known_token_strong():
    from httpwarden.checks import check_referrer_policy

    f = check_referrer_policy({"Referrer-Policy": "unsafe-url, strict-origin-when-cross-origin"})
    assert f.passed


def test_referrer_policy_ignores_unknown_trailing_token():
    from httpwarden.checks import check_referrer_policy

    f = check_referrer_policy({"Referrer-Policy": "no-referrer, bogus-value"})
    assert f.passed


def test_referrer_policy_only_unknown_tokens_is_weak():
    from httpwarden.checks import check_referrer_policy

    f = check_referrer_policy({"Referrer-Policy": "bogus-value"})
    assert not f.passed
