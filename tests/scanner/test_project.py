import os

import pytest
from infrinx_scanner.project import scan_project


def test_scans_supported_files_recursively(tmp_path):
    fake_api_key = "generic_test_" + "123456789abcdef"

    (tmp_path / "app.py").write_text(
        'api_key = "' + fake_api_key + '"' + "\n",
        encoding="utf-8",
    )

    nested = tmp_path / "src" / "config"
    nested.mkdir(parents=True)

    fake_secret = "production_secret_" + "123456"

    (nested / ".env.production").write_text(
        'SECRET_KEY="' + fake_secret + '"' + "\n",
        encoding="utf-8",
    )

    findings = scan_project(tmp_path)

    assert len(findings) == 2
    assert {finding.file_path for finding in findings} == {
        "app.py",
        "src/config/.env.production",
    }


def test_skips_ignored_directories(tmp_path):
    ignored = tmp_path / "node_modules"
    ignored.mkdir()

    fake_api_key = "generic_test_" + "123456789abcdef"

    (ignored / "package.js").write_text(
        'api_key = "' + fake_api_key + '"' + "\n",
        encoding="utf-8",
    )

    assert scan_project(tmp_path) == []


def test_skips_unsupported_files(tmp_path):
    source = tmp_path / "notes.txt"
    fake_api_key = "sk_test_" + "123456789abcdef"

    source.write_text(
        'api_key = "' + fake_api_key + '"' + "\n",
        encoding="utf-8",
    )

    assert scan_project(tmp_path) == []


def test_skips_oversized_files(tmp_path):
    source = tmp_path / "large.py"
    fake_api_key = "sk_test_" + "123456789abcdef"

    source.write_text(
        'api_key = "' + fake_api_key + '"' + "\n",
        encoding="utf-8",
    )

    findings = scan_project(tmp_path, max_file_size=10)

    assert findings == []


def test_excludes_user_configured_directories(tmp_path):
    excluded = tmp_path / "generated"
    excluded.mkdir()
    (excluded / "config.py").write_text('api_key = "ci_test_123456789"', encoding="utf-8")

    assert scan_project(tmp_path, excluded_directories={"generated"}) == []


@pytest.mark.parametrize("directory_name", ["NODE_MODULES"])
def test_builtin_exclusions_are_case_insensitive(tmp_path, directory_name):
    ignored = tmp_path / directory_name
    ignored.mkdir()
    (ignored / "config.py").write_text('api_key = "generic_test_123456789"', encoding="utf-8")

    assert scan_project(tmp_path) == []


def test_user_exclusion_is_case_insensitive_and_recursive(tmp_path):
    excluded = tmp_path / "Generated" / "nested"
    excluded.mkdir(parents=True)
    (excluded / "config.py").write_text('api_key = "generic_test_123456789"', encoding="utf-8")

    assert scan_project(tmp_path, excluded_directories={"generated"}) == []


def test_rejects_a_symlinked_project_root(tmp_path):
    target = tmp_path / "outside"
    target.mkdir()
    (target / "config.py").write_text('api_key = "generic_test_123456789"', encoding="utf-8")
    link = tmp_path / "project-link"

    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"cannot create directory symlink: {error}")

    with pytest.raises(ValueError, match="symlink or junction"):
        scan_project(link)
