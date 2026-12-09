"""Weighted scoring and letter grading, in the spirit of Mozilla Observatory
and aegis-audit's CIS-style grading: start from a baseline and subtract
weighted penalties for each failed check, then floor at 0.
"""

from __future__ import annotations

from httpwarden.models import SEVERITY_WEIGHT, Finding

BASELINE_SCORE = 100.0

_GRADE_BANDS = (
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
)


def compute_score(findings: list[Finding]) -> float:
    score = BASELINE_SCORE
    for finding in findings:
        if not finding.passed:
            score -= SEVERITY_WEIGHT[finding.severity]
    return max(0.0, round(score, 1))


def score_to_grade(score: float) -> str:
    for threshold, letter in _GRADE_BANDS:
        if score >= threshold:
            return letter
    return "F"


_GRADE_ORDER = ["F", "D", "C", "B", "A"]


def grade_meets_threshold(grade: str, minimum_grade: str) -> bool:
    """True if grade is at least as good as minimum_grade (A is best)."""
    return _GRADE_ORDER.index(grade) >= _GRADE_ORDER.index(minimum_grade)
