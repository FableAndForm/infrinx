from infrinx_scanner.secrets import SECRET_PATTERNS, scan_file


def test_detects_api_key(tmp_path):
    source = tmp_path / "example.py"
    fake_api_key = "generic_test_" + "123456789abcdef"

    source.write_text(
        'api_key = "' + fake_api_key + '"' + "\n",
        encoding="utf-8",
    )

    findings = scan_file(source)

    assert len(findings) == 1
    assert findings[0].rule_id == "INFRINX001"
    assert findings[0].severity == "high"
    assert findings[0].line_number == 1
    assert fake_api_key not in findings[0].redacted_value


def test_does_not_detect_normal_code(tmp_path):
    source = tmp_path / "normal.py"
    source.write_text(
        'print("Hello, Infrinx")\n',
        encoding="utf-8",
    )

    assert scan_file(source) == []


def test_detects_private_key_marker(tmp_path):
    source = tmp_path / "private_key.txt"
    private_key_marker = "-----BEGIN " + "PRIVATE KEY-----"

    source.write_text(
        private_key_marker + "\n",
        encoding="utf-8",
    )

    findings = scan_file(source)

    assert len(findings) == 1
    assert findings[0].rule_id == "INFRINX002"
    assert findings[0].severity == "critical"
    assert findings[0].redacted_value == "[REDACTED]"


def test_generic_secret_pattern_has_one_secret_capture_group():
    pattern = SECRET_PATTERNS[0][3]

    assert pattern.groups == 1
    assert pattern.search('api_key = "secret-value-123"').group(1) == "secret-value-123"


def test_generic_rule_does_not_flag_short_or_unquoted_values(tmp_path):
    source = tmp_path / "normal.py"
    source.write_text(
        "api_key = 'short'\napi_key = os.environ['API_KEY']\nsecret_key = None\n",
        encoding="utf-8",
    )

    assert scan_file(source) == []


def test_skips_binary_like_utf8_content_with_a_nul_byte(tmp_path):
    source = tmp_path / "binary.py"
    source.write_bytes(b"\x00api_key = 'generic_test_123456789'\n")

    assert scan_file(source) == []


def test_detects_provider_tokens_without_exposing_values(tmp_path):
    source = tmp_path / "config.js"
    values = {
        "aws": "AKIA1234567890ABCDEF",
        "github": "ghp_" + "a" * 36,
        "slack": "xoxb-" + "1234567890-abcdefghij",
        "stripe": "sk_live_" + "a" * 24,
        "google": "AIza" + "a" * 35,
    }
    source.write_text("\n".join(values.values()), encoding="utf-8")

    findings = scan_file(source)

    assert {finding.rule_id for finding in findings} == {
        "INFRINX003",
        "INFRINX004",
        "INFRINX005",
        "INFRINX006",
        "INFRINX007",
    }
    assert all(
        value not in finding.redacted_value for value in values.values() for finding in findings
    )


def test_stripe_key_supersedes_overlapping_generic_finding(tmp_path):
    source = tmp_path / "config.py"
    stripe_key = "sk_test_" + "123456789abcdef"
    source.write_text(f'api_key = "{stripe_key}"', encoding="utf-8")

    findings = scan_file(source)

    assert [finding.rule_id for finding in findings] == ["INFRINX006"]
    assert stripe_key not in findings[0].redacted_value


def test_distinct_credentials_on_one_line_are_not_merged(tmp_path):
    source = tmp_path / "config.py"
    generic_key = "generic_test_123456789abcdef"
    stripe_key = "sk_test_123456789abcdef"
    source.write_text(
        f'api_key = "{generic_key}"; stripe_key = "{stripe_key}"',
        encoding="utf-8",
    )

    findings = scan_file(source)

    assert [finding.rule_id for finding in findings] == ["INFRINX001", "INFRINX006"]
    assert all(
        value not in finding.redacted_value
        for value in (generic_key, stripe_key)
        for finding in findings
    )
