"""Command line interface for httpwarden."""

from __future__ import annotations

import argparse
import sys

from httpwarden import __version__
from httpwarden.models import TargetResult
from httpwarden.report_console import render_console
from httpwarden.report_json import render_json
from httpwarden.report_sarif import render_sarif
from httpwarden.scanner import scan_url
from httpwarden.scoring import grade_meets_threshold

VALID_GRADES = ("A", "B", "C", "D", "F")


def _read_urls_from_file(path: str) -> list[str]:
    urls = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def _render(results: list[TargetResult], fmt: str) -> str:
    if fmt == "json":
        return render_json(results)
    if fmt == "sarif":
        return render_sarif(results)
    return render_console(results)


def _worst_grade(results: list[TargetResult]) -> str:
    grades = [r.grade for r in results if r.error is None]
    if not grades:
        return "F"
    return min(grades, key=lambda g: VALID_GRADES.index(g))


def _fail_on_triggered(results: list[TargetResult], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    if any(r.error for r in results):
        return True
    if fail_on.upper() in VALID_GRADES:
        worst = _worst_grade(results)
        return not grade_meets_threshold(worst, fail_on.upper())
    try:
        threshold = float(fail_on)
    except ValueError:
        return False
    return any(r.score < threshold for r in results if r.error is None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="httpwarden", description="HTTP security header auditor")
    parser.add_argument("--version", action="version", version=f"httpwarden {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan one or more HTTP(S) targets")
    scan.add_argument("url", nargs="?", help="target URL to scan")
    scan.add_argument("--file", help="file containing one URL per line")
    scan.add_argument(
        "--format",
        choices=["console", "json", "sarif"],
        default="console",
        help="output format",
    )
    scan.add_argument(
        "--fail-on",
        help="exit non-zero if the worst grade is below this (A-F) or score is below this number",
    )
    scan.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    scan.add_argument("--no-color", action="store_true", help="disable colored console output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        urls = []
        if args.url:
            urls.append(args.url)
        if args.file:
            urls.extend(_read_urls_from_file(args.file))

        if not urls:
            parser.error("provide a URL or --file with one or more URLs")

        results = [scan_url(url, timeout=args.timeout) for url in urls]
        output = _render(results, args.format)
        print(output)

        if any(r.error for r in results):
            return 2
        if _fail_on_triggered(results, args.fail_on):
            return 1
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
