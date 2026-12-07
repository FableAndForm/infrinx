"""Tests for the Infrinx command-line interface."""

import json

from infrinx_cli.main import format_json, format_sarif, format_text, main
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


def test_format_text_with_no_findings():
    assert format_text([]) == "No potential secrets detected."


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
