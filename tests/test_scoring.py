from __future__ import annotations

from httpwarden.models import Finding, Severity
from httpwarden.scoring import compute_score, grade_meets_threshold, score_to_grade


def _finding(severity: Severity, passed: bool = False) -> Finding:
    return Finding("x", "x", passed, severity, "msg")


class TestComputeScore:
    def test_no_findings_is_full_score(self):
        assert compute_score([]) == 100.0

    def test_all_passed_is_full_score(self):
        findings = [_finding(Severity.CRITICAL, passed=True), _finding(Severity.HIGH, passed=True)]
        assert compute_score(findings) == 100.0

    def test_single_critical_failure_deducts_25(self):
        assert compute_score([_finding(Severity.CRITICAL)]) == 75.0

    def test_single_high_failure_deducts_15(self):
        assert compute_score([_finding(Severity.HIGH)]) == 85.0

    def test_medium_failure_deducts_8(self):
        assert compute_score([_finding(Severity.MEDIUM)]) == 92.0

    def test_low_failure_deducts_3(self):
        assert compute_score([_finding(Severity.LOW)]) == 97.0

    def test_info_failure_deducts_nothing(self):
        assert compute_score([_finding(Severity.INFO)]) == 100.0

    def test_score_floors_at_zero(self):
        findings = [_finding(Severity.CRITICAL) for _ in range(10)]
        assert compute_score(findings) == 0.0

    def test_mixed_findings_sum_correctly(self):
        findings = [_finding(Severity.HIGH), _finding(Severity.MEDIUM), _finding(Severity.LOW)]
        assert compute_score(findings) == 100.0 - 15 - 8 - 3


class TestScoreToGrade:
    def test_90_is_a(self):
        assert score_to_grade(90) == "A"

    def test_100_is_a(self):
        assert score_to_grade(100) == "A"

    def test_89_is_b(self):
        assert score_to_grade(89.9) == "B"

    def test_80_is_b(self):
        assert score_to_grade(80) == "B"

    def test_70_is_c(self):
        assert score_to_grade(70) == "C"

    def test_60_is_d(self):
        assert score_to_grade(60) == "D"

    def test_59_is_f(self):
        assert score_to_grade(59.9) == "F"

    def test_0_is_f(self):
        assert score_to_grade(0) == "F"


class TestGradeMeetsThreshold:
    def test_a_meets_a(self):
        assert grade_meets_threshold("A", "A") is True

    def test_b_meets_c(self):
        assert grade_meets_threshold("B", "C") is True

    def test_c_does_not_meet_b(self):
        assert grade_meets_threshold("C", "B") is False

    def test_f_does_not_meet_d(self):
        assert grade_meets_threshold("F", "D") is False

    def test_f_meets_f(self):
        assert grade_meets_threshold("F", "F") is True
