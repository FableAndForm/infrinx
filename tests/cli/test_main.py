"""Tests for the Infrinx command-line interface."""

import json
from dataclasses import replace

import pytest
from infrinx_cli.main import format_json, format_sarif, format_text, main
from infrinx_scanner.dependencies import DependencyFinding, dependency_fingerprint
from infrinx_scanner.secrets import Finding


def make_finding() -> Finding:
    """Create a sample finding for CLI tests."""

    return Finding(
        rule_id="INFRINX001",
        severity="high",
        file_path="config.py",
        line_number=3,
        message="Generic API key or secret assignment",
        redacted_value="sk********",
    )


def make_dependency_finding(version: str = "4.17.21") -> DependencyFinding:
    vulnerability_id = "GHSA-test"
    return DependencyFinding(
        rule_id=vulnerability_id,
        severity="HIGH",
        file_path="package-lock.json",
        line_number=1,
        message="Dependency vulnerability",
        vulnerability_id=vulnerability_id,
        package_name="lodash",
        ecosystem="npm",
        installed_version=version,
        affected_versions=("SEMVER: introduced=0, fixed=4.17.22",),
        fixed_versions=("4.17.22",),
        references=("https://example.test/advisory",),
        fingerprint=dependency_fingerprint(
            vulnerability_id, "lodash", "npm", version, "package-lock.json"
        ),
    )


def test_format_text_with_no_findings():
    assert format_text([]) == "No findings detected."


def test_format_text_with_findings():
    output = format_text([make_finding()])

    assert "INFRINX001" in output
    assert "config.py" in output
    assert "Line: 3" in output


def test_format_json_with_no_findings():
    report = json.loads(format_json([]))

    assert report["scanner"] == "Infrinx"
    assert report["total_findings"] == 0
    assert report["findings"] == []


def test_format_json_does_not_expose_secret():
    finding = make_finding()
    report = format_json([finding])

    assert "sk********" not in report
    assert "INFRINX001" in report


def test_format_sarif_is_valid_and_does_not_expose_secret():
    report = json.loads(format_sarif([make_finding()]))

    assert report["version"] == "2.1.0"
    result = report["runs"][0]["results"][0]
    assert result["ruleId"] == "INFRINX001"
    assert "sk********" not in json.dumps(report)


def test_format_sarif_uri_encodes_special_path_characters():
    finding = Finding(
        rule_id="INFRINX001",
        severity="high",
        file_path="config files/secret#%.py",
        line_number=4,
        message="Generic API key or secret assignment",
        redacted_value="ge********",
    )

    report = json.loads(format_sarif([finding]))
    uri = report["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]

    assert uri == "config%20files/secret%23%25.py"


def test_dependency_finding_is_supported_in_json_and_sarif():
    finding = make_dependency_finding()

    report = json.loads(format_json([finding]))
    sarif = json.loads(format_sarif([finding]))

    assert report["findings"][0]["vulnerability_id"] == "GHSA-test"
    assert report["findings"][0]["installed_version"] == "4.17.21"
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "GHSA-test"
    assert result["properties"]["affectedVersions"] == ["SEMVER: introduced=0, fixed=4.17.22"]
    assert result["properties"]["fixedVersions"] == ["4.17.22"]
    assert "https://example.test/advisory" in json.dumps(sarif)


def test_main_returns_zero_for_clean_project(tmp_path):
    (tmp_path / "app.py").write_text(
        'print("hello")',
        encoding="utf-8",
    )

    result = main(["scan", str(tmp_path), "--fail-on-findings"])

    assert result == 0


def test_main_returns_one_when_findings_exist(tmp_path):
    fake_key = "ci_test_" + "123456789abcdef"

    (tmp_path / "config.py").write_text(
        f'api_key = "{fake_key}"',
        encoding="utf-8",
    )

    result = main(["scan", str(tmp_path), "--fail-on-findings"])

    assert result == 1


def test_main_applies_case_insensitive_nested_directory_exclusion(tmp_path):
    excluded = tmp_path / "Generated" / "nested"
    excluded.mkdir(parents=True)
    (excluded / "config.py").write_text('api_key = "generic_test_123456789"', encoding="utf-8")

    result = main(["scan", str(tmp_path), "--exclude-dir", "generated", "--fail-on-findings"])

    assert result == 0


def test_main_dependency_scan_exit_code_and_baseline(monkeypatch, tmp_path):
    finding = make_dependency_finding()
    monkeypatch.setattr("infrinx_cli.main.scan_dependencies", lambda *args, **kwargs: [finding])
    baseline = tmp_path / ".infrinx-baseline.json"

    assert main(["scan", str(tmp_path), "--generate-baseline", str(baseline)]) == 0
    assert main(["scan", str(tmp_path), "--baseline", str(baseline), "--fail-on-findings"]) == 0
    assert main(["scan", str(tmp_path), "--dependency-scan", "--fail-on-findings"]) == 1


def test_main_rejects_accidental_baseline_overwrite(monkeypatch, tmp_path):
    monkeypatch.setattr("infrinx_cli.main.scan_dependencies", lambda *args, **kwargs: [])
    baseline = tmp_path / ".infrinx-baseline.json"
    baseline.write_text('{"version": 1, "findings": []}\n', encoding="utf-8")

    assert main(["scan", str(tmp_path), "--generate-baseline", str(baseline)]) == 2


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        ("critical", "error"),
        ("HIGH", "error"),
        ("medium", "warning"),
        ("MODERATE", "warning"),
        ("low", "warning"),
        (None, "note"),
        ("unrecognized", "note"),
    ],
)
def test_sarif_maps_severity_levels(severity, level):
    finding = replace(make_dependency_finding(), severity=severity)

    report = json.loads(format_sarif([finding]))

    assert report["runs"][0]["results"][0]["level"] == level


def test_unresolved_go_finding_is_explicit_in_all_formats():
    finding = replace(
        make_dependency_finding(),
        ecosystem="Go",
        package_name="example.com/module",
        resolved=False,
        message=(
            "Candidate advisory for unresolved Go module reference; "
            "not a confirmed installed vulnerability"
        ),
    )

    text = format_text([finding])
    report = json.loads(format_json([finding]))
    sarif = json.loads(format_sarif([finding]))

    assert "Version reference:" in text
    assert "Installed:" not in text
    assert "not confirmed installed" in text
    assert report["findings"][0]["resolved"] is False
    assert sarif["runs"][0]["results"][0]["properties"]["resolved"] is False
    assert (
        "not a confirmed installed vulnerability"
        in sarif["runs"][0]["results"][0]["message"]["text"]
    )
