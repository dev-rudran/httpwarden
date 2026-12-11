"""Header and cookie checks against OWASP Secure Headers / Mozilla Observatory
style controls.

References:
  - OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
  - Mozilla HTTP Observatory scoring guide:
    https://github.com/mdn/mdn-http-observatory/blob/main/docs/scoring.md
  - MDN HTTP headers reference: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers
"""

from __future__ import annotations

import re
from http.client import HTTPMessage

from httpwarden.models import Finding, Severity

OWASP_REF = "OWASP Secure Headers Project"
MOZILLA_REF = "Mozilla HTTP Observatory scoring guide"

_UNSAFE_CSP_TOKENS = ("'unsafe-inline'", "'unsafe-eval'")
_WILDCARD_SOURCE = re.compile(r"(^|\s)\*(\s|;|$)")


def _get_header(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitive single header lookup."""
    name_lower = name.lower()
    for key, value in headers.items():
        if key.lower() == name_lower:
            return value
    return None


def check_csp(headers: dict[str, str]) -> Finding:
    """Check Content-Security-Policy for presence and unsafe directives."""
    value = _get_header(headers, "Content-Security-Policy")
    if value is None:
        return Finding(
            "csp-present",
            "Content-Security-Policy",
            False,
            Severity.HIGH,
            "No Content-Security-Policy header was sent.",
            OWASP_REF,
        )

    problems = []
    directives = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        directives[tokens[0].lower()] = tokens[1:]

    relevant = {
        d: v for d, v in directives.items() if d in ("default-src", "script-src", "style-src")
    }
    for directive, sources in relevant.items():
        joined = " ".join(sources)
        for unsafe in _UNSAFE_CSP_TOKENS:
            if unsafe in joined:
                problems.append(f"{directive} allows {unsafe}")
        if _WILDCARD_SOURCE.search(" " + joined + " "):
            problems.append(f"{directive} allows a wildcard (*) source")

    if problems:
        return Finding(
            "csp-present",
            "Content-Security-Policy",
            False,
            Severity.MEDIUM,
            "CSP is present but overly permissive: " + "; ".join(problems),
            OWASP_REF,
            {"value": value},
        )

    return Finding(
        "csp-present",
        "Content-Security-Policy",
        True,
        Severity.HIGH,
        "CSP is present and does not allow unsafe-inline/unsafe-eval/wildcard sources.",
        OWASP_REF,
        {"value": value},
    )


def check_hsts(headers: dict[str, str], is_https: bool) -> Finding:
    """Check Strict-Transport-Security on HTTPS responses."""
    if not is_https:
        return Finding(
            "hsts",
            "Strict-Transport-Security",
            False,
            Severity.INFO,
            "Target was served over plain HTTP; HSTS does not apply.",
            OWASP_REF,
        )

    value = _get_header(headers, "Strict-Transport-Security")
    if value is None:
        return Finding(
            "hsts",
            "Strict-Transport-Security",
            False,
            Severity.HIGH,
            "No Strict-Transport-Security header was sent over HTTPS.",
            OWASP_REF,
        )

    max_age_match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    max_age = int(max_age_match.group(1)) if max_age_match else 0
    has_subdomains = "includesubdomains" in value.lower()

    min_age = 15552000  # 180 days, Mozilla Observatory floor for full credit
    if max_age < min_age:
        return Finding(
            "hsts",
            "Strict-Transport-Security",
            False,
            Severity.MEDIUM,
            f"HSTS max-age is {max_age}s, below the recommended {min_age}s minimum.",
            MOZILLA_REF,
            {"value": value},
        )

    if not has_subdomains:
        return Finding(
            "hsts",
            "Strict-Transport-Security",
            False,
            Severity.LOW,
            "HSTS is present but missing includeSubDomains.",
            MOZILLA_REF,
            {"value": value},
        )

    return Finding(
        "hsts",
        "Strict-Transport-Security",
        True,
        Severity.HIGH,
        f"HSTS present with max-age={max_age} and includeSubDomains.",
        MOZILLA_REF,
        {"value": value},
    )


def check_x_content_type_options(headers: dict[str, str]) -> Finding:
    value = _get_header(headers, "X-Content-Type-Options")
    if value is None or value.strip().lower() != "nosniff":
        return Finding(
            "x-content-type-options",
            "X-Content-Type-Options",
            False,
            Severity.LOW,
            "X-Content-Type-Options: nosniff was not sent.",
            OWASP_REF,
            {"value": value},
        )
    return Finding(
        "x-content-type-options",
        "X-Content-Type-Options",
        True,
        Severity.LOW,
        "X-Content-Type-Options: nosniff is set.",
        OWASP_REF,
        {"value": value},
    )


def check_frame_protection(headers: dict[str, str]) -> Finding:
    xfo = _get_header(headers, "X-Frame-Options")
    csp = _get_header(headers, "Content-Security-Policy")
    has_frame_ancestors = bool(csp) and "frame-ancestors" in csp.lower()

    if has_frame_ancestors:
        return Finding(
            "frame-protection",
            "Clickjacking protection",
            True,
            Severity.MEDIUM,
            "CSP frame-ancestors directive restricts framing.",
            OWASP_REF,
            {"source": "csp"},
        )

    if xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        return Finding(
            "frame-protection",
            "Clickjacking protection",
            True,
            Severity.MEDIUM,
            f"X-Frame-Options: {xfo.strip()} restricts framing.",
            OWASP_REF,
            {"value": xfo},
        )

    return Finding(
        "frame-protection",
        "Clickjacking protection",
        False,
        Severity.MEDIUM,
        "Neither a restrictive X-Frame-Options nor CSP frame-ancestors was found.",
        OWASP_REF,
    )


_REFERRER_POLICY_TOKENS = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}


def check_referrer_policy(headers: dict[str, str]) -> Finding:
    value = _get_header(headers, "Referrer-Policy")
    weak_values = {"unsafe-url", ""}
    if value is None:
        return Finding(
            "referrer-policy",
            "Referrer-Policy",
            False,
            Severity.LOW,
            "No Referrer-Policy header was sent.",
            OWASP_REF,
        )
    # Per the W3C Referrer Policy spec, a comma-separated list is allowed and
    # browsers apply the last token they recognise, so evaluate that one.
    tokens = [t.strip().lower() for t in value.split(",")]
    known = [t for t in tokens if t in _REFERRER_POLICY_TOKENS]
    effective = known[-1] if known else ""
    if effective in weak_values:
        return Finding(
            "referrer-policy",
            "Referrer-Policy",
            False,
            Severity.LOW,
            f"Referrer-Policy is set to a weak value: {value!r}.",
            OWASP_REF,
            {"value": value},
        )
    return Finding(
        "referrer-policy",
        "Referrer-Policy",
        True,
        Severity.LOW,
        f"Referrer-Policy is set to {value!r}.",
        OWASP_REF,
        {"value": value},
    )


def check_permissions_policy(headers: dict[str, str]) -> Finding:
    value = _get_header(headers, "Permissions-Policy")
    if value is None:
        return Finding(
            "permissions-policy",
            "Permissions-Policy",
            False,
            Severity.LOW,
            "No Permissions-Policy header was sent.",
            OWASP_REF,
        )
    return Finding(
        "permissions-policy",
        "Permissions-Policy",
        True,
        Severity.LOW,
        "Permissions-Policy is present.",
        OWASP_REF,
        {"value": value},
    )


_COOP_ISOLATING = ("same-origin", "same-origin-allow-popups", "noopener-allow-popups")


def check_coop(headers: dict[str, str]) -> Finding:
    """Cross-Origin-Opener-Policy: isolate the browsing context group.

    Per MDN, COOP is a structured header whose token may be followed by
    parameters (e.g. ``same-origin; report-to="coop"``). ``unsafe-none`` is
    the browser default and offers no isolation, so it is treated like a
    missing header. Unrecognised tokens are ignored by browsers and fail.
    """
    value = _get_header(headers, "Cross-Origin-Opener-Policy")
    rule, title = "coop", "Cross-Origin-Opener-Policy"
    if value is None:
        return Finding(
            rule,
            title,
            False,
            Severity.LOW,
            "No Cross-Origin-Opener-Policy header was sent; cross-origin "
            "windows can keep a reference to this page (XS-Leaks).",
            OWASP_REF,
        )
    token = value.split(";", 1)[0].strip().strip('"').lower()
    if token in _COOP_ISOLATING:
        return Finding(
            rule,
            title,
            True,
            Severity.LOW,
            f"Cross-Origin-Opener-Policy is {token}.",
            OWASP_REF,
            {"value": value},
        )
    if token in ("unsafe-none",):
        detail = "Cross-Origin-Opener-Policy is unsafe-none, which disables isolation."
    else:
        detail = f"Cross-Origin-Opener-Policy value {token!r} is not recognised by browsers."
    return Finding(rule, title, False, Severity.LOW, detail, OWASP_REF, {"value": value})


def check_server_leak(headers: dict[str, str]) -> Finding:
    server = _get_header(headers, "Server")
    powered_by = _get_header(headers, "X-Powered-By")
    leaks = []
    version_pattern = re.compile(r"\d+\.\d+")
    if server and version_pattern.search(server):
        leaks.append(f"Server: {server}")
    if powered_by:
        leaks.append(f"X-Powered-By: {powered_by}")

    if leaks:
        return Finding(
            "server-leak",
            "Server/version disclosure",
            False,
            Severity.LOW,
            "Response discloses server or framework version info: " + "; ".join(leaks),
            OWASP_REF,
            {"server": server, "x_powered_by": powered_by},
        )
    return Finding(
        "server-leak",
        "Server/version disclosure",
        True,
        Severity.LOW,
        "No version-identifying Server or X-Powered-By header found.",
        OWASP_REF,
        {"server": server, "x_powered_by": powered_by},
    )


def _parse_set_cookie_headers(raw_headers: HTTPMessage | list[tuple[str, str]]) -> list[str]:
    """Return every raw Set-Cookie header value, since dict-style header maps
    collapse repeated headers and lose cookies."""
    if isinstance(raw_headers, HTTPMessage):
        return raw_headers.get_all("Set-Cookie") or []
    return [v for k, v in raw_headers if k.lower() == "set-cookie"]


def check_cookies(set_cookie_values: list[str]) -> Finding:
    if not set_cookie_values:
        return Finding(
            "cookie-flags",
            "Cookie security flags",
            True,
            Severity.INFO,
            "No cookies were set by this response.",
            OWASP_REF,
        )

    issues = []
    for raw in set_cookie_values:
        name = raw.split("=", 1)[0].strip()
        lowered = raw.lower()
        missing = []
        if "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        elif re.search(r"samesite\s*=\s*none", lowered) and "secure" not in lowered:
            missing.append("SameSite=None requires Secure")
        if missing:
            issues.append(f"{name}: missing {', '.join(missing)}")

    if issues:
        return Finding(
            "cookie-flags",
            "Cookie security flags",
            False,
            Severity.MEDIUM,
            "One or more cookies lack recommended flags: " + "; ".join(issues),
            OWASP_REF,
            {"cookies": set_cookie_values},
        )

    return Finding(
        "cookie-flags",
        "Cookie security flags",
        True,
        Severity.MEDIUM,
        "All cookies set Secure, HttpOnly and SameSite.",
        OWASP_REF,
        {"cookies": set_cookie_values},
    )
