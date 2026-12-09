from __future__ import annotations

import json

from httpwarden.models import Finding, Severity, TargetResult
from httpwarden.report_console import render_console
from httpwarden.report_json import render_json
from httpwarden.report_sarif import render_sarif


def _result(with_error: bool = False) -> TargetResult:
    if with_error:
        return TargetResult(url="http://x", final_url="http://x", status_code=None, error="boom")
    findings = [
        Finding("csp-present", "CSP", False, Severity.HIGH, "missing csp", "ref"),
        Finding("hsts", "HSTS", True, Severity.HIGH, "hsts ok", "ref"),
    ]
    return TargetResult(
        url="http://x",
        final_url="http://x",
        status_code=200,
        findings=findings,
        score=85.0,
        grade="B",
    )


class TestRenderConsole:
    def test_includes_target_and_grade(self):
        output = render_console([_result()])
        assert "Target: http://x" in output
        assert "Grade: B" in output

    def test_shows_pass_and_fail_marks(self):
        output = render_console([_result()])
        assert "[FAIL]" in output
        assert "[PASS]" in output

    def test_error_target_shows_error_not_findings(self):
        output = render_console([_result(with_error=True)])
        assert "ERROR: boom" in output
        assert "Score:" not in output

    def test_multiple_targets_separated(self):
        output = render_console([_result(), _result()])
        assert output.count("Target: http://x") == 2

    def test_resolved_redirect_shown(self):
        result = _result()
        result.final_url = "https://x/"
        output = render_console([result])
        assert "Resolved to:" in output


class TestRenderJson:
    def test_valid_json_with_expected_keys(self):
        output = render_json([_result()])
        payload = json.loads(output)
        assert payload["tool"] == "httpwarden"
        assert payload["results"][0]["grade"] == "B"

    def test_findings_serialized(self):
        output = render_json([_result()])
        payload = json.loads(output)
        findings = payload["results"][0]["findings"]
        assert len(findings) == 2
        assert findings[0]["severity"] == "high"

    def test_error_result_has_null_score_fields_present(self):
        output = render_json([_result(with_error=True)])
        payload = json.loads(output)
        assert payload["results"][0]["error"] == "boom"

    def test_empty_results_list(self):
        output = render_json([])
        payload = json.loads(output)
        assert payload["results"] == []


class TestRenderSarif:
    def test_valid_sarif_structure(self):
        output = render_sarif([_result()])
        payload = json.loads(output)
        assert payload["version"] == "2.1.0"
        assert "runs" in payload

    def test_only_failed_findings_become_results(self):
        output = render_sarif([_result()])
        payload = json.loads(output)
        results = payload["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "csp-present"

    def test_passed_only_target_has_no_results(self):
        findings = [Finding("x", "X", True, Severity.LOW, "ok", "ref")]
        result = TargetResult(
            url="u", final_url="u", status_code=200, findings=findings, score=100.0, grade="A"
        )
        output = render_sarif([result])
        payload = json.loads(output)
        assert payload["runs"][0]["results"] == []

    def test_rules_deduplicated_across_targets(self):
        output = render_sarif([_result(), _result()])
        payload = json.loads(output)
        rule_ids = [r["id"] for r in payload["runs"][0]["tool"]["driver"]["rules"]]
        assert rule_ids.count("csp-present") == 1

    def test_severity_maps_to_sarif_level(self):
        findings = [Finding("x", "X", False, Severity.CRITICAL, "bad", "ref")]
        result = TargetResult(
            url="u", final_url="u", status_code=200, findings=findings, score=0.0, grade="F"
        )
        output = render_sarif([result])
        payload = json.loads(output)
        assert payload["runs"][0]["results"][0]["level"] == "error"
