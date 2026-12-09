"""Shared data models for httpwarden checks and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Severity of a failed or weakened check, used for weighting and SARIF levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

SEVERITY_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


@dataclass
class Finding:
    """A single check result against one target."""

    check_id: str
    title: str
    passed: bool
    severity: Severity
    message: str
    reference: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "passed": self.passed,
            "severity": self.severity.value,
            "message": self.message,
            "reference": self.reference,
            "details": self.details,
        }


@dataclass
class TargetResult:
    """All findings for one scanned URL, plus the computed score and grade."""

    url: str
    final_url: str
    status_code: int | None
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    score: float = 0.0
    grade: str = "F"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "error": self.error,
            "score": self.score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }
