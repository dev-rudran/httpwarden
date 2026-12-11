"""Fetches targets with safe GET/HEAD requests and runs all checks."""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from httpwarden import checks, tls_checks
from httpwarden.models import Finding, Severity, TargetResult
from httpwarden.scoring import compute_score, score_to_grade

USER_AGENT = "httpwarden/0.1 (+https://github.com/dev-rudran/httpwarden)"


@dataclass
class FetchResult:
    final_url: str
    status_code: int
    headers: dict[str, str]
    raw_set_cookie: list[str]


class FetchError(Exception):
    pass


def fetch(url: str, timeout: float = 10.0) -> FetchResult:
    """Issue a single safe GET request, following redirects, no payloads."""
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        # Scheme is restricted to http/https by scan_url before fetch() is called.
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            headers = dict(response.headers.items())
            raw_cookies = checks._parse_set_cookie_headers(response.headers)
            return FetchResult(
                final_url=response.url,
                status_code=response.status,
                headers=headers,
                raw_set_cookie=raw_cookies,
            )
    except urllib.error.HTTPError as exc:
        headers = dict(exc.headers.items()) if exc.headers else {}
        raw_cookies = checks._parse_set_cookie_headers(exc.headers) if exc.headers else []
        return FetchResult(
            final_url=exc.url or url,
            status_code=exc.code,
            headers=headers,
            raw_set_cookie=raw_cookies,
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise FetchError(str(exc)) from exc


def run_header_checks(
    headers: dict[str, str], raw_set_cookie: list[str], is_https: bool
) -> list[Finding]:
    return [
        checks.check_csp(headers),
        checks.check_hsts(headers, is_https),
        checks.check_x_content_type_options(headers),
        checks.check_frame_protection(headers),
        checks.check_referrer_policy(headers),
        checks.check_permissions_policy(headers),
        checks.check_coop(headers),
        checks.check_server_leak(headers),
        checks.check_cookies(raw_set_cookie),
    ]


def run_tls_checks(hostname: str, port: int) -> list[Finding]:
    try:
        info = tls_checks.get_certificate_info(hostname, port)
    except Exception as exc:
        return [
            Finding(
                "tls-connection",
                "TLS connection",
                False,
                Severity.HIGH,
                f"Could not establish a TLS connection: {exc}",
                tls_checks.TLS_REF,
            )
        ]
    return [
        tls_checks.check_tls_protocol(info["protocol"]),
        tls_checks.check_certificate_expiry(info["expires_at"]),
    ]


def scan_url(url: str, timeout: float = 10.0) -> TargetResult:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return TargetResult(
            url=url,
            final_url=url,
            status_code=None,
            error=f"Unsupported URL scheme: {parsed.scheme!r}. Use http or https.",
        )

    try:
        fetched = fetch(url, timeout=timeout)
    except FetchError as exc:
        return TargetResult(url=url, final_url=url, status_code=None, error=str(exc))

    final_parsed = urlparse(fetched.final_url)
    is_https = final_parsed.scheme == "https"

    findings = run_header_checks(fetched.headers, fetched.raw_set_cookie, is_https)

    if is_https:
        port = final_parsed.port or 443
        findings.extend(run_tls_checks(final_parsed.hostname, port))

    score = compute_score(findings)
    grade = score_to_grade(score)

    return TargetResult(
        url=url,
        final_url=fetched.final_url,
        status_code=fetched.status_code,
        findings=findings,
        score=score,
        grade=grade,
    )
