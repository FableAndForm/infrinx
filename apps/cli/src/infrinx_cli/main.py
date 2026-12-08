"""Command-line interface for Infrinx."""

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

from infrinx_scanner.baseline import BaselineError, apply_baseline, load_baseline, write_baseline
from infrinx_scanner.dependencies import DependencyFinding, scan_dependencies
from infrinx_scanner.osv import OsvError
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

    scan_parser.add_argument(
        "--dependency-scan",
        action="store_true",
        help="Scan supported dependency lockfiles using OSV.dev",
    )

    scan_parser.add_argument(
        "--baseline",
        type=Path,
        help="Suppress dependency findings recorded in a baseline file",
    )

    scan_parser.add_argument(
        "--generate-baseline",
        type=Path,
        metavar="PATH",
        help="Write current dependency findings to a new baseline file",
    )

    scan_parser.add_argument(
        "--force-baseline",
        action="store_true",
        help="Allow --generate-baseline to overwrite an existing baseline",
    )

    return parser


def _severity(finding: object) -> str:
    return (getattr(finding, "severity", None) or "unknown").upper()


def _sarif_level(finding: object) -> str:
    severity = _severity(finding).lower()
    if severity in {"critical", "high"}:
        return "error"
    if severity in {"medium", "moderate", "low"}:
        return "warning"
    return "note"


def format_text(findings: list) -> str:
    """Format findings for terminal output."""

    if not findings:
        return "No findings detected."

    lines = [f"Found {len(findings)} potential finding(s):", ""]

    for finding in findings:
        lines.extend(
            [
                f"[{_severity(finding)}] {finding.rule_id}",
                f"  File: {finding.file_path}",
                f"  Line: {finding.line_number}",
                f"  Finding: {finding.message}",
                "",
            ]
        )
        if isinstance(finding, DependencyFinding):
            resolution = (
                "confirmed"
                if finding.resolved
                else "unresolved module reference; not confirmed installed"
            )
            version_label = "Installed" if finding.resolved else "Version reference"
            lines.extend(
                [
                    f"  Package: {finding.package_name} ({finding.ecosystem})",
                    f"  {version_label}: {finding.installed_version}",
                    f"  Fixed: {', '.join(finding.fixed_versions) or 'Not provided'}",
                    f"  Resolution: {resolution}",
                    *([f"  Marker: {finding.marker}"] if finding.marker else []),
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
                **(
                    {
                        "finding_type": "dependency",
                        "vulnerability_id": finding.vulnerability_id,
                        "aliases": list(finding.aliases),
                        "package_name": finding.package_name,
                        "ecosystem": finding.ecosystem,
                        "installed_version": finding.installed_version,
                        "affected_versions": list(finding.affected_versions),
                        "fixed_versions": list(finding.fixed_versions),
                        "references": list(finding.references),
                        "fingerprint": finding.fingerprint,
                        "resolved": finding.resolved,
                        "severity_scores": list(finding.severity_scores),
                        "marker": finding.marker,
                    }
                    if isinstance(finding, DependencyFinding)
                    else {"finding_type": "secret"}
                ),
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
                        "level": _sarif_level(finding),
                        "message": {"text": finding.message},
                        **(
                            {
                                "properties": {
                                    "findingType": "dependency",
                                    "vulnerabilityAliases": list(finding.aliases),
                                    "packageName": finding.package_name,
                                    "ecosystem": finding.ecosystem,
                                    "installedVersion": finding.installed_version,
                                    "affectedVersions": list(finding.affected_versions),
                                    "fixedVersions": list(finding.fixed_versions),
                                    "references": list(finding.references),
                                    "resolved": finding.resolved,
                                    "severityScores": list(finding.severity_scores),
                                    "marker": finding.marker,
                                }
                            }
                            if isinstance(finding, DependencyFinding)
                            else {}
                        ),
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

        if args.baseline and args.generate_baseline:
            parser.error("--baseline and --generate-baseline cannot be combined")
        if args.force_baseline and not args.generate_baseline:
            parser.error("--force-baseline requires --generate-baseline")

        try:
            secret_findings = scan_project(
                project_path,
                excluded_directories=set(args.exclude_dir),
            )
            dependency_findings: list[DependencyFinding] = []
            if args.dependency_scan or args.baseline or args.generate_baseline:
                dependency_findings = scan_dependencies(
                    project_path,
                    excluded_directories=set(args.exclude_dir),
                )

                if args.generate_baseline:
                    if args.output and args.output.resolve() == args.generate_baseline.resolve():
                        raise BaselineError("Report output and baseline path must differ")
                    write_baseline(
                        args.generate_baseline,
                        dependency_findings,
                        force=args.force_baseline,
                    )

                if args.baseline:
                    dependency_findings = apply_baseline(
                        dependency_findings,
                        load_baseline(args.baseline),
                    )

            findings = [*secret_findings, *dependency_findings]
        except (BaselineError, OsvError, OSError, ValueError) as error:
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
