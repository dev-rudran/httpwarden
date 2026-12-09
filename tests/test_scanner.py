from __future__ import annotations

from httpwarden.scanner import FetchError, fetch, scan_url


class TestFetch:
    def test_fetch_returns_headers_and_status(self, test_server):
        test_server.set_response([("X-Test", "1")])
        result = fetch(test_server.url)
        assert result.status_code == 200
        assert result.headers.get("X-Test") == "1"

    def test_fetch_collects_multiple_set_cookie_headers(self, test_server):
        test_server.set_response(
            [("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Strict"), ("Set-Cookie", "b=2")]
        )
        result = fetch(test_server.url)
        assert len(result.raw_set_cookie) == 2

    def test_fetch_non_2xx_status_does_not_raise(self, test_server):
        test_server.set_response([], status=404)
        result = fetch(test_server.url)
        assert result.status_code == 404

    def test_fetch_connection_refused_raises(self):
        import pytest

        with pytest.raises(FetchError):
            fetch("http://127.0.0.1:1/", timeout=1.0)

    def test_fetch_invalid_host_raises(self):
        import pytest

        with pytest.raises(FetchError):
            fetch("http://this-host-should-not-resolve.invalid/", timeout=2.0)


class TestScanUrl:
    def test_unsupported_scheme_returns_error(self):
        result = scan_url("ftp://example.com/")
        assert result.error is not None
        assert result.findings == []

    def test_connection_error_sets_error_not_exception(self):
        result = scan_url("http://127.0.0.1:1/", timeout=1.0)
        assert result.error is not None

    def test_plain_http_target_skips_tls_checks(self, test_server):
        test_server.set_response([])
        result = scan_url(test_server.url)
        tls_ids = {f.check_id for f in result.findings if f.check_id.startswith("tls")}
        assert tls_ids == set()

    def test_plain_http_target_marks_hsts_informational(self, test_server):
        test_server.set_response([])
        result = scan_url(test_server.url)
        hsts = next(f for f in result.findings if f.check_id == "hsts")
        assert hsts.severity.value == "info"

    def test_weak_target_gets_low_score_and_grade(self, test_server):
        test_server.set_response([])
        result = scan_url(test_server.url)
        assert result.score < 100
        assert result.grade in ("A", "B", "C", "D", "F")

    def test_well_configured_headers_score_higher(self, test_server):
        test_server.set_response(
            [
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "geolocation=()"),
            ]
        )
        weak = scan_url(test_server.url)
        test_server.set_response([])
        bare = scan_url(test_server.url)
        assert weak.score > bare.score

    def test_result_includes_final_url_and_status(self, test_server):
        test_server.set_response([])
        result = scan_url(test_server.url)
        assert result.status_code == 200
        assert result.final_url.startswith("http://")
