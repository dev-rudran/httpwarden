"""SARIF 2.1.0 report rendering for CI code-scanning integration."""

from __future__ import annotations

import json

from httpwarden import __version__
from httpwarden.models import SEVERITY_TO_SARIF_LEVEL, TargetResult

SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _rule(check_id: str, title: str, reference: str) -> dict:
    return {
        "id": check_id,
        "name": title,
        "shortDescription": {"text": title},
        "helpUri": "https://github.com/dev-rudran/httpwarden#checks",
        "properties": {"reference": reference},
    }


def render_sarif(results: list[TargetResult]) -> str:
    rules: dict[str, dict] = {}
    all_results = []

    for target in results:
        for finding in target.findings:
            if finding.passed:
                continue
            if finding.check_id not in rules:
                rules[finding.check_id] = _rule(finding.check_id, finding.title, finding.reference)
            all_results.append(
                {
                    "ruleId": finding.check_id,
                    "level": SEVERITY_TO_SARIF_LEVEL[finding.severity],
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": target.final_url},
                            }
                        }
                    ],
                    "properties": {"severity": finding.severity.value, "target": target.url},
                }
            )

    sarif = {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "httpwarden",
                        "version": __version__,
                        "informationUri": "https://github.com/dev-rudran/httpwarden",
                        "rules": list(rules.values()),
                    }
                },
                "results": all_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, default=str)
