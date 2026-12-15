"""Command-line interface for promptguard-lint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .scanner import Finding, Severity, scan_directory


def _to_sarif(findings: List[Finding]) -> dict[str, object]:
    """Convert findings into a minimal SARIF v2.1.0 report for GitHub Code Scanning."""
    level_map = {
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
    }
    results = [
        {
            "ruleId": f.rule_id,
            "level": level_map[f.severity],
            "message": {"text": f"{f.title}. {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                        "region": {"startLine": f.line_number},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "promptguard-lint",
                        "version": __version__,
                    }
                },
                "results": results,
            }
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="promptguard",
        description="Static security and secret-leak linter for AI prompts and LLM projects.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_cmd = subparsers.add_parser("scan", help="Scan a file or directory for security issues.")
    scan_cmd.add_argument("target", nargs="?", default=".", help="Path to scan (default: .)")
    scan_cmd.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    scan_cmd.add_argument(
        "--min-severity",
        choices=("high", "medium", "low"),
        default="low",
        help="Minimum severity to report (default: low)",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if findings at or above this severity exist (default: high)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.target)
        if not target.exists():
            print(f"Error: target path '{target}' does not exist.", file=sys.stderr)
            return 2

        findings = scan_directory(target, min_severity=Severity(args.min_severity))

        if args.format == "json":
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        elif args.format == "sarif":
            print(json.dumps(_to_sarif(findings), indent=2))
        else:
            if not findings:
                print("promptguard: no issues found.")
            else:
                for f in findings:
                    print(
                        f"[{f.severity.value.upper()}] {f.rule_id} "
                        f"{f.file_path}:{f.line_number} - {f.title}\n"
                        f"  snippet: {f.snippet}\n"
                        f"  fix:     {f.remediation}"
                    )
                print(f"\nTotal findings: {len(findings)}")

        if args.fail_on != "none":
            rank = {"high": 0, "medium": 1, "low": 2}
            threshold = rank[args.fail_on]
            if any(rank[f.severity.value] <= threshold for f in findings):
                return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
