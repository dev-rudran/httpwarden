"""JSON report rendering."""

from __future__ import annotations

import json

from httpwarden import __version__
from httpwarden.models import TargetResult


def render_json(results: list[TargetResult]) -> str:
    payload = {
        "tool": "httpwarden",
        "version": __version__,
        "results": [result.to_dict() for result in results],
    }
    return json.dumps(payload, indent=2, default=str)
