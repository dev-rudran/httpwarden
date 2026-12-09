"""TLS checks using only the standard library ssl module.

References:
  - Mozilla TLS recommendations: https://wiki.mozilla.org/Security/Server_Side_TLS
  - OWASP Transport Layer Protection Cheat Sheet
"""

from __future__ import annotations

import datetime
import socket
import ssl

from httpwarden.models import Finding, Severity

TLS_REF = "Mozilla TLS recommendations"

_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}


def get_certificate_info(hostname: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Connect and return protocol version plus certificate expiry info.

    Raises on connection/handshake failure; callers must handle that.
    """
    context = ssl.create_default_context()
    with (
        socket.create_connection((hostname, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=hostname) as tls_sock,
    ):
        cert = tls_sock.getpeercert()
        protocol = tls_sock.version()
    not_after = cert.get("notAfter") if cert else None
    expires_at = None
    if not_after:
        expires_at = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
    return {"protocol": protocol, "expires_at": expires_at, "certificate": cert}


def check_tls_protocol(protocol: str | None) -> Finding:
    if protocol is None:
        return Finding(
            "tls-protocol",
            "TLS protocol version",
            False,
            Severity.INFO,
            "Could not determine the negotiated TLS protocol version.",
            TLS_REF,
        )
    if protocol in _WEAK_PROTOCOLS:
        return Finding(
            "tls-protocol",
            "TLS protocol version",
            False,
            Severity.CRITICAL,
            f"Negotiated protocol {protocol} is deprecated and insecure.",
            TLS_REF,
            {"protocol": protocol},
        )
    return Finding(
        "tls-protocol",
        "TLS protocol version",
        True,
        Severity.CRITICAL,
        f"Negotiated protocol {protocol} is modern and acceptable.",
        TLS_REF,
        {"protocol": protocol},
    )


def check_certificate_expiry(
    expires_at: datetime.datetime | None,
    now: datetime.datetime | None = None,
    warn_days: int = 14,
) -> Finding:
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)

    if expires_at is None:
        return Finding(
            "tls-cert-expiry",
            "Certificate validity",
            False,
            Severity.INFO,
            "Could not read certificate expiry.",
            TLS_REF,
        )

    remaining = expires_at - now
    if remaining.total_seconds() <= 0:
        return Finding(
            "tls-cert-expiry",
            "Certificate validity",
            False,
            Severity.CRITICAL,
            f"Certificate expired on {expires_at.isoformat()}.",
            TLS_REF,
            {"expires_at": expires_at.isoformat()},
        )
    if remaining.days <= warn_days:
        return Finding(
            "tls-cert-expiry",
            "Certificate validity",
            False,
            Severity.MEDIUM,
            f"Certificate expires in {remaining.days} day(s), on {expires_at.isoformat()}.",
            TLS_REF,
            {"expires_at": expires_at.isoformat(), "days_remaining": remaining.days},
        )
    return Finding(
        "tls-cert-expiry",
        "Certificate validity",
        True,
        Severity.CRITICAL,
        f"Certificate is valid for {remaining.days} more day(s).",
        TLS_REF,
        {"expires_at": expires_at.isoformat(), "days_remaining": remaining.days},
    )
