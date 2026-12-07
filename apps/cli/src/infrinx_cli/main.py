"""Command-line interface for Infrinx."""

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

from infrinx_scanner.project import scan_project


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="infrinx",
        description="Infrinx security scanner",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a project directory for exposed secrets",
    )

    scan_parser.add_argument(
        "path",
        type=Path,
        help="Path to the project directory",
    )

    scan_parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )

    scan_parser.add_argument(
        "--output",
        type=Path,
        help="Save the report to a file",
    )

    scan_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Return exit code 1 if findings are detected",
    )

    scan_parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        metavar="NAME",
        help="Exclude a directory name (repeatable)",
    )

    return parser


def format_text(findings: list) -> str:
    """Format findings for terminal output."""

    if not findings:
        return "No potential secrets detected."

    lines = [f"Found {len(findings)} potential secret(s):", ""]

    for finding in findings:
        lines.extend(
            [
                f"[{finding.severity.upper()}] {finding.rule_id}",
                f"  File: {finding.file_path}",
                f"  Line: {finding.line_number}",
                f"  Finding: {finding.message}",
                "",
            ]
        )

    return "\n".join(lines)


def format_json(findings: list) -> str:
    """Format findings as JSON without exposing secret values."""

    report = {
        "scanner": "Infrinx",
        "version": "0.1.0",
        "total_findings": len(findings),
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "file_path": finding.file_path,
                "line_number": finding.line_number,
                "message": finding.message,
            }
            for finding in findings
        ],
    }

    return json.dumps(report, indent=2)


def format_sarif(findings: list) -> str:
    """Format findings as SARIF 2.1.0 without including secret values."""

    report = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Infrinx", "version": "0.1.0"}},
                "results": [
                    {
                        "ruleId": finding.rule_id,
                        "level": "error" if finding.severity in {"high", "critical"} else "warning",
                        "message": {"text": finding.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": quote(
                                            finding.file_path.replace("\\", "/"),
                                            safe="/",
                                        )
                                    },
                                    "region": {"startLine": finding.line_number},
                                }
                            }
                        ],
                    }
                    for finding in findings
                ],
            }
        ],
    }
    return json.dumps(report, indent=2)


def main(argv: list[str] | None = None) -> int:
    """Run the Infrinx CLI."""

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        project_path = args.path

        if not project_path.is_dir():
            parser.error(f"Project directory does not exist: {project_path}")

        try:
            findings = scan_project(project_path, excluded_directories=set(args.exclude_dir))
        except (OSError, ValueError) as error:
            print(f"Scan failed: {error}", file=sys.stderr)
            return 2

        if args.format == "json":
            output = format_json(findings)
        elif args.format == "sarif":
            output = format_sarif(findings)
        else:
            output = format_text(findings)

        if args.output:
            try:
                args.output.write_text(output + "\n", encoding="utf-8")
            except OSError as error:
                print(f"Could not write report: {error}", file=sys.stderr)
                return 2

            print(f"Report saved to: {args.output}")
        else:
            print(output)

        if args.fail_on_findings and findings:
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
