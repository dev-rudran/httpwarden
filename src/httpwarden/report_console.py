"""Console report rendering: a readable tree per target."""

from __future__ import annotations

from httpwarden.models import TargetResult

_PASS_MARK = "PASS"  # nosec B105
_FAIL_MARK = "FAIL"


def render_console(results: list[TargetResult], use_color: bool = True) -> str:
    lines = []
    for result in results:
        lines.append(f"Target: {result.url}")
        if result.final_url != result.url:
            lines.append(f"  Resolved to: {result.final_url}")

        if result.error:
            lines.append(f"  ERROR: {result.error}")
            lines.append("")
            continue

        lines.append(f"  Status: {result.status_code}")
        lines.append(f"  Score: {result.score}/100  Grade: {result.grade}")
        lines.append("")
        for finding in result.findings:
            mark = _PASS_MARK if finding.passed else _FAIL_MARK
            lines.append(f"  [{mark}] {finding.title} ({finding.severity.value})")
            lines.append(f"        {finding.message}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
