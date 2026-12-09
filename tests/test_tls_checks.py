from __future__ import annotations

import datetime

from httpwarden import tls_checks
from httpwarden.models import Severity


class TestCheckTlsProtocol:
    def test_none_is_informational(self):
        finding = tls_checks.check_tls_protocol(None)
        assert finding.passed is False
        assert finding.severity == Severity.INFO

    def test_tlsv1_fails_critical(self):
        finding = tls_checks.check_tls_protocol("TLSv1")
        assert finding.passed is False
        assert finding.severity == Severity.CRITICAL

    def test_tlsv1_1_fails(self):
        finding = tls_checks.check_tls_protocol("TLSv1.1")
        assert finding.passed is False

    def test_tlsv1_2_passes(self):
        finding = tls_checks.check_tls_protocol("TLSv1.2")
        assert finding.passed is True

    def test_tlsv1_3_passes(self):
        finding = tls_checks.check_tls_protocol("TLSv1.3")
        assert finding.passed is True


class TestCheckCertificateExpiry:
    def test_none_is_informational(self):
        finding = tls_checks.check_certificate_expiry(None)
        assert finding.passed is False
        assert finding.severity == Severity.INFO

    def test_already_expired_fails_critical(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        expired = now - datetime.timedelta(days=5)
        finding = tls_checks.check_certificate_expiry(expired, now=now)
        assert finding.passed is False
        assert finding.severity == Severity.CRITICAL

    def test_expiring_soon_fails_medium(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        soon = now + datetime.timedelta(days=5)
        finding = tls_checks.check_certificate_expiry(soon, now=now, warn_days=14)
        assert finding.passed is False
        assert finding.severity == Severity.MEDIUM

    def test_healthy_certificate_passes(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        far = now + datetime.timedelta(days=300)
        finding = tls_checks.check_certificate_expiry(far, now=now)
        assert finding.passed is True

    def test_exactly_at_warn_boundary_fails(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        boundary = now + datetime.timedelta(days=14)
        finding = tls_checks.check_certificate_expiry(boundary, now=now, warn_days=14)
        assert finding.passed is False

    def test_custom_warn_days_respected(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        in_20_days = now + datetime.timedelta(days=20)
        finding = tls_checks.check_certificate_expiry(in_20_days, now=now, warn_days=30)
        assert finding.passed is False


class TestGetCertificateInfo:
    def test_connection_error_raises(self):
        import pytest

        with pytest.raises(OSError):
            tls_checks.get_certificate_info("127.0.0.1", port=1, timeout=1.0)
