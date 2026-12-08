import json
from urllib.error import HTTPError

import infrinx_scanner.baseline as baseline_module
import infrinx_scanner.dependencies as dependencies_module
import pytest
from infrinx_scanner.baseline import BaselineError, apply_baseline, load_baseline, write_baseline
from infrinx_scanner.dependencies import (
    Dependency,
    DependencyFinding,
    DependencyParseError,
    VersionParserUnavailable,
    _affected_data,
    _merge_dependency_findings,
    dependency_fingerprint,
    parse_dependency_file,
    scan_dependencies,
)
from infrinx_scanner.osv import OsvClient, OsvError, OsvResponseError


def test_parses_requirements_txt(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "requests==2.31.0\nflask[async]==3.0.0\n",
        encoding="utf-8",
    )

    dependencies = parse_dependency_file(path, "requirements.txt")

    assert [(item.name, item.version, item.ecosystem) for item in dependencies] == [
        ("requests", "2.31.0", "PyPI"),
        ("flask", "3.0.0", "PyPI"),
    ]


def test_unpinned_requirements_are_not_reported_as_clean(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("requests>=2.0\n", encoding="utf-8")

    with pytest.raises(DependencyParseError, match="unpinned"):
        parse_dependency_file(path, "requirements.txt")


@pytest.mark.parametrize(
    "content",
    [
        "requests>=2.0,<3\n",
        "requests @ https://example.test/requests.whl\n",
        "git+https://github.com/example/project.git\n",
        "requests==not-a-version\n",
    ],
)
def test_unsupported_requirement_constraints_are_rejected(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(DependencyParseError):
        parse_dependency_file(path, "requirements.txt")


@pytest.mark.parametrize("version", ["1!1.0", "1.0.dev1", "1.0rc1"])
def test_requirements_accept_valid_pep440_versions(tmp_path, version):
    path = tmp_path / "requirements.txt"
    path.write_text(f"example=={version}\n", encoding="utf-8")

    dependencies = parse_dependency_file(path, "requirements.txt")

    assert [(item.name, item.version) for item in dependencies] == [("example", version)]


def test_requirements_reject_malformed_pep440_version(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("example==1.0..1\n", encoding="utf-8")

    with pytest.raises(DependencyParseError, match="Invalid requirement version"):
        parse_dependency_file(path, "requirements.txt")


def test_requirements_markers_are_supported(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text('requests[security]==2.31.0; python_version >= "3.8"\n', encoding="utf-8")

    dependencies = parse_dependency_file(path, "requirements.txt")

    assert [(item.name, item.version) for item in dependencies] == [("requests", "2.31.0")]


def test_lockfile_takes_precedence_over_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
        encoding="utf-8",
    )
    queries = []

    def post(url, body, headers, timeout):
        batch = json.loads(body)["queries"]
        queries.extend(batch)
        return json.dumps({"results": [{"vulns": []} for _ in batch]}).encode()

    assert scan_dependencies(tmp_path, client=OsvClient(post=post)) == []
    assert [query["version"] for query in queries] == ["2.31.0"]


def test_python_lock_precedence_is_scoped_to_one_directory(tmp_path):
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8"
    )
    nested = tmp_path / "service"
    nested.mkdir()
    (nested / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    queries = []

    def post(url, body, headers, timeout):
        batch = json.loads(body)["queries"]
        queries.extend(batch)
        return json.dumps({"results": [{"vulns": []} for _ in batch]}).encode()

    scan_dependencies(tmp_path, client=OsvClient(post=post))

    assert {query["package"]["name"] for query in queries} == {"requests", "flask"}


def test_multiple_requirements_files_are_scanned_without_a_lockfile(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    queries = []

    def post(url, body, headers, timeout):
        batch = json.loads(body)["queries"]
        queries.extend(batch)
        return json.dumps({"results": [{"vulns": []} for _ in batch]}).encode()

    scan_dependencies(tmp_path, client=OsvClient(post=post))

    assert {query["package"]["name"] for query in queries} == {"requests", "pytest"}


def test_independent_python_projects_keep_their_own_requirements(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8"
    )
    (first / "requirements.txt").write_text("ignored==1.0.0\n", encoding="utf-8")
    (second / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    queries = []

    def post(url, body, headers, timeout):
        batch = json.loads(body)["queries"]
        queries.extend(batch)
        return json.dumps({"results": [{"vulns": []} for _ in batch]}).encode()

    scan_dependencies(tmp_path, client=OsvClient(post=post))

    assert {query["package"]["name"] for query in queries} == {"requests", "flask"}


def test_poetry_and_uv_locks_are_scoped_independently(tmp_path):
    poetry_dir = tmp_path / "poetry"
    uv_dir = tmp_path / "uv"
    poetry_dir.mkdir()
    uv_dir.mkdir()
    (poetry_dir / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8"
    )
    (poetry_dir / "requirements.txt").write_text("ignored==1.0.0\n", encoding="utf-8")
    (uv_dir / "uv.lock").write_text(
        '[[package]]\nname = "flask"\nversion = "3.0.0"\n', encoding="utf-8"
    )
    (uv_dir / "requirements.txt").write_text("also-ignored==1.0.0\n", encoding="utf-8")
    queries = []

    def post(url, body, headers, timeout):
        batch = json.loads(body)["queries"]
        queries.extend(batch)
        return json.dumps({"results": [{"vulns": []} for _ in batch]}).encode()

    scan_dependencies(tmp_path, client=OsvClient(post=post))

    assert {query["package"]["name"] for query in queries} == {"requests", "flask"}


@pytest.mark.parametrize(
    ("filename", "content", "expected"),
    [
        (
            "poetry.lock",
            '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
            ("requests", "2.31.0", "PyPI"),
        ),
        (
            "uv.lock",
            'version = 1\n[[package]]\nname = "requests"\nversion = "2.31.0"\n',
            ("requests", "2.31.0", "PyPI"),
        ),
        (
            "Cargo.lock",
            '[[package]]\nname = "serde"\nversion = "1.0.200"\n',
            ("serde", "1.0.200", "crates.io"),
        ),
    ],
)
def test_parses_toml_lockfiles(tmp_path, filename, content, expected):
    path = tmp_path / filename
    path.write_text(content, encoding="utf-8")

    dependencies = parse_dependency_file(path, filename)

    assert [(item.name, item.version, item.ecosystem) for item in dependencies] == [expected]


def test_parses_package_lock_json(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.21"},
                    "node_modules/@scope/pkg": {"version": "2.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )

    dependencies = parse_dependency_file(path, "package-lock.json")

    assert {(item.name, item.version) for item in dependencies} == {
        ("lodash", "4.17.21"),
        ("@scope/pkg", "2.0.0"),
    }


def test_parses_pnpm_and_yarn_lockfiles(tmp_path):
    pnpm = tmp_path / "pnpm-lock.yaml"
    pnpm.write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  lodash@4.17.21:\n"
        "    resolution: {}\n"
        "  '@scope/pkg@2.0.0':\n"
        "    resolution: {}\n",
        encoding="utf-8",
    )
    yarn = tmp_path / "yarn.lock"
    yarn.write_text(
        'lodash@^4.17.0:\n  version "4.17.21"\n\n"@scope/pkg@^2.0.0":\n  version "2.0.0"\n',
        encoding="utf-8",
    )

    pnpm_dependencies = parse_dependency_file(pnpm, "pnpm-lock.yaml")
    yarn_dependencies = parse_dependency_file(yarn, "yarn.lock")

    assert [(item.name, item.version) for item in pnpm_dependencies] == [
        ("lodash", "4.17.21"),
        ("@scope/pkg", "2.0.0"),
    ]
    assert {(item.name, item.version) for item in yarn_dependencies} == {
        ("lodash", "4.17.21"),
        ("@scope/pkg", "2.0.0"),
    }


def test_parses_go_sum(tmp_path):
    path = tmp_path / "go.sum"
    path.write_text(
        "golang.org/x/text v0.14.0 h1:hash\n"
        "golang.org/x/text v0.14.0/go.mod h1:hash2\n"
        "golang.org/x/text v0.15.0 h1:hash3\n",
        encoding="utf-8",
    )

    dependencies = parse_dependency_file(path, "go.sum")

    assert [(item.name, item.version, item.ecosystem) for item in dependencies] == [
        ("golang.org/x/text", "v0.14.0", "Go"),
        ("golang.org/x/text", "v0.15.0", "Go"),
    ]
    assert all(not item.resolved for item in dependencies)


def test_malformed_and_unsupported_dependency_files_fail_safely(tmp_path):
    malformed = tmp_path / "poetry.lock"
    malformed.write_text("not = [valid", encoding="utf-8")

    with pytest.raises(DependencyParseError):
        parse_dependency_file(malformed, "poetry.lock")

    unsupported = tmp_path / "package.json"
    unsupported.write_text("{}", encoding="utf-8")
    with pytest.raises(DependencyParseError, match="Unsupported"):
        parse_dependency_file(unsupported, "package.json")


def test_osv_vulnerabilities_are_mapped_without_inventing_severity(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.21"}}}),
        encoding="utf-8",
    )

    def post(url, body, headers, timeout):
        request = json.loads(body)
        assert request["queries"][0]["package"]["ecosystem"] == "npm"
        assert timeout == 3.0
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-test",
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.22"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                                "references": [{"url": "https://example.test/advisory"}],
                            }
                        ]
                    }
                ]
            }
        ).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(timeout=3.0, post=post))

    assert len(findings) == 1
    assert findings[0].vulnerability_id == "GHSA-test"
    assert findings[0].severity is None
    assert findings[0].fixed_versions == ("4.17.22",)
    assert findings[0].references == ("https://example.test/advisory",)


def test_osv_clean_response_returns_no_findings(tmp_path):
    path = tmp_path / "go.sum"
    path.write_text("example.com/module v1.2.3 h1:hash\n", encoding="utf-8")

    def post(url, body, headers, timeout):
        return b'{"results": [{"vulns": []}]}'

    assert scan_dependencies(path.parent, client=OsvClient(post=post)) == []


def test_osv_severity_data_is_preserved_only_when_reliable(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/a": {"version": "1.0.0"}}}),
        encoding="utf-8",
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-a",
                                "affected": [
                                    {
                                        "package": {"name": "a", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                            }
                                        ],
                                    }
                                ],
                                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}],
                                "database_specific": {"severity": "HIGH"},
                            },
                            {
                                "id": "GHSA-b",
                                "affected": [
                                    {
                                        "package": {"name": "a", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                            }
                                        ],
                                    }
                                ],
                                "severity": [{"score": "not-a-level"}],
                            },
                        ]
                    }
                ]
            }
        ).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(post=post))

    assert findings[0].severity == "HIGH"
    assert findings[0].severity_scores == ("CVSS:3.1/AV:N",)
    assert findings[1].severity is None


def test_osv_maps_multiple_packages_and_vulnerabilities(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps(
            {
                "packages": {
                    "node_modules/a": {"version": "1.0.0"},
                    "node_modules/b": {"version": "2.0.0"},
                }
            }
        ),
        encoding="utf-8",
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-a",
                                "affected": [
                                    {
                                        "package": {"name": "a", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                            }
                                        ],
                                    }
                                ],
                            },
                            {
                                "id": "CVE-a",
                                "affected": [
                                    {
                                        "package": {"name": "a", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                            }
                                        ],
                                    }
                                ],
                            },
                        ]
                    },
                    {
                        "vulns": [
                            {
                                "id": "GHSA-b",
                                "affected": [
                                    {
                                        "package": {"name": "b", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    },
                ]
            }
        ).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(post=post))

    assert [finding.vulnerability_id for finding in findings] == [
        "CVE-a",
        "GHSA-a",
        "GHSA-b",
    ]


@pytest.mark.parametrize(
    "post",
    [
        lambda url, body, headers, timeout: (_ for _ in ()).throw(TimeoutError()),
        lambda url, body, headers, timeout: b"not-json",
    ],
)
def test_osv_failures_do_not_look_like_clean_scans(tmp_path, post):
    path = tmp_path / "go.sum"
    path.write_text("example.com/module v1.2.3 h1:hash\n", encoding="utf-8")

    with pytest.raises((OsvError, OsvResponseError)):
        scan_dependencies(path.parent, client=OsvClient(post=post))


def test_osv_rate_limit_is_reported_as_failure():
    def post(url, body, headers, timeout):
        raise HTTPError(url, 429, "rate limited", {}, None)

    with pytest.raises(OsvError, match="rate limit"):
        OsvClient(post=post).query_batch(
            [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.21"}]
        )


def _finding(version="4.17.21", vulnerability_id="GHSA-test", aliases=()):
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
            vulnerability_id, "lodash", "npm", version, "package-lock.json", aliases
        ),
        aliases=tuple(aliases),
    )


def test_baseline_is_stable_exact_and_version_sensitive(tmp_path):
    baseline = tmp_path / ".infrinx-baseline.json"
    finding = _finding()
    write_baseline(baseline, [finding])
    first = baseline.read_text(encoding="utf-8")
    write_baseline(baseline, [finding], force=True)

    assert baseline.read_text(encoding="utf-8") == first
    assert apply_baseline([finding, _finding(version="4.17.22")], load_baseline(baseline)) == [
        _finding(version="4.17.22")
    ]
    assert apply_baseline([_finding(vulnerability_id="GHSA-new")], load_baseline(baseline))
    with pytest.raises(BaselineError):
        write_baseline(baseline, [finding])


def test_invalid_baseline_is_rejected(tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"version": 99, "findings": []}', encoding="utf-8")

    with pytest.raises(BaselineError):
        load_baseline(baseline)


def test_baseline_symlink_destination_is_rejected(tmp_path):
    target = tmp_path / "target.json"
    target.write_text("original", encoding="utf-8")
    destination = tmp_path / "baseline.json"
    try:
        destination.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")

    with pytest.raises(BaselineError, match="symlink"):
        write_baseline(destination, [_finding()], force=True)

    assert target.read_text(encoding="utf-8") == "original"


def test_baseline_write_failure_cleans_up_temporary_file(tmp_path, monkeypatch):
    baseline = tmp_path / "baseline.json"

    def fail_replace(source, destination):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(baseline_module.os, "replace", fail_replace)

    with pytest.raises(BaselineError, match="Could not write"):
        write_baseline(baseline, [_finding()], force=True)

    assert not baseline.exists()
    assert list(tmp_path.glob(".baseline.json.*.tmp")) == []


@pytest.mark.parametrize(
    "content",
    [
        'requests==2.31.0; python_version >= "3.8"\n',
        'requests==2.31.0; (sys_platform == "win32" or sys_platform == "linux")\n',
    ],
)
def test_valid_requirement_markers_are_preserved(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content, encoding="utf-8")

    dependencies = parse_dependency_file(path, "requirements.txt")

    assert dependencies[0].marker in content


def test_invalid_requirement_marker_is_rejected(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("requests==2.31.0; definitely arbitrary\n", encoding="utf-8")

    with pytest.raises(DependencyParseError, match="Invalid environment marker"):
        parse_dependency_file(path, "requirements.txt")


@pytest.mark.parametrize(
    "directive", ["-r other.txt", "--requirement other.txt", "-e git+https://example.test/repo.git"]
)
def test_requirement_includes_and_unsupported_directives_are_rejected(tmp_path, directive):
    path = tmp_path / "requirements.txt"
    path.write_text(directive + "\n", encoding="utf-8")

    with pytest.raises(DependencyParseError, match="Unsupported requirement directive"):
        parse_dependency_file(path, "requirements.txt")


def test_affected_records_are_matched_to_dependency_identity(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/a": {"version": "1.0.0"}}}), encoding="utf-8"
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-multi",
                                "affected": [
                                    {
                                        "package": {"name": "other", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "9.9.9"},
                                                ],
                                            }
                                        ],
                                    },
                                    {
                                        "package": {"name": "a", "ecosystem": "PyPI"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "8.8.8"},
                                                ],
                                            }
                                        ],
                                    },
                                    {
                                        "package": {"name": "a", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "1.1.0"},
                                                ],
                                            }
                                        ],
                                    },
                                ],
                            }
                        ]
                    }
                ]
            }
        ).encode()

    findings = scan_dependencies(tmp_path, client=OsvClient(post=post))

    assert findings[0].fixed_versions == ("1.1.0",)
    assert findings[0].affected_versions == ("ECOSYSTEM: introduced=0, fixed=1.1.0",)


def test_unresolved_go_advisory_is_marked_as_candidate(tmp_path):
    path = tmp_path / "go.sum"
    path.write_text("example.com/module v1.2.3 h1:hash\n", encoding="utf-8")

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GO-test",
                                "affected": [
                                    {
                                        "package": {
                                            "name": "example.com/module",
                                            "ecosystem": "Go",
                                        },
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "9.9.9"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
        ).encode()

    finding = scan_dependencies(path.parent, client=OsvClient(post=post))[0]

    assert finding.resolved is False
    assert "not a confirmed installed vulnerability" in finding.message


def test_baseline_no_overwrite_if_destination_appears_before_final_write(tmp_path, monkeypatch):
    baseline = tmp_path / ".infrinx-baseline.json"
    original = '{"version": 1, "findings": ["preserved"]}\n'

    def create_destination(source, destination):
        destination.write_text(original, encoding="utf-8")
        raise FileExistsError(destination)

    monkeypatch.setattr(baseline_module.os, "link", create_destination)

    with pytest.raises(BaselineError, match="already exists"):
        write_baseline(baseline, [_finding()])

    assert baseline.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("..infrinx-baseline.json.*.tmp")) == []


@pytest.mark.parametrize(
    "marker",
    [
        '(python_version >= "3.8"',
        'python_version >= "3.8")',
        'python_version ~= "3.8"',
        'python_version >= "3.8" and (sys_platform == "win32"',
    ],
)
def test_malformed_requirement_markers_are_rejected(tmp_path, marker):
    path = tmp_path / "requirements.txt"
    path.write_text(f"requests==2.31.0; {marker}\n", encoding="utf-8")

    with pytest.raises(DependencyParseError, match="Invalid environment marker"):
        parse_dependency_file(path, "requirements.txt")


def test_package_lock_malformed_packages_structure_is_rejected(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps({"packages": ["not-a-map"]}), encoding="utf-8")

    with pytest.raises(DependencyParseError, match="packages structure"):
        parse_dependency_file(path, "package-lock.json")


@pytest.mark.parametrize(
    "document",
    [
        {"packages": {"node_modules/a": "invalid"}},
        {"packages": {"node_modules/a": {"name": "a"}}},
        {"dependencies": ["invalid"]},
        {"dependencies": {"a": {"dependencies": []}}},
        {"dependencies": {"a": {"version": 1}}},
    ],
)
def test_package_lock_malformed_records_are_rejected(tmp_path, document):
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(DependencyParseError):
        parse_dependency_file(path, "package-lock.json")


def test_osv_batch_summary_fetches_full_advisory_metadata():
    calls = []

    def post(url, body, headers, timeout):
        return (
            b'{"results": [{"vulns": [{"id": "GHSA-detail", "modified": "2026-01-01T00:00:00Z"}]}]}'
        )

    def get(url, headers, timeout):
        calls.append(url)
        return json.dumps(
            {
                "id": "GHSA-detail",
                "affected": [
                    {
                        "package": {"name": "lodash", "ecosystem": "npm"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                            }
                        ],
                    }
                ],
                "references": [{"url": "https://example.test/detail"}],
            }
        ).encode()

    results = OsvClient(post=post, get=get).query_batch(
        [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}]
    )

    assert calls == ["https://api.osv.dev/v1/vulns/GHSA-detail"]
    assert results[0]["vulns"][0]["affected"]
    assert results[0]["vulns"][0]["references"]


@pytest.mark.parametrize(
    "affected",
    [
        None,
        {},
        [{"package": {"name": "other", "ecosystem": "npm"}}],
        [{"package": {"name": "lodash", "ecosystem": "PyPI"}}],
    ],
)
def test_osv_advisory_without_matching_affected_record_is_ignored(tmp_path, affected):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}), encoding="utf-8"
    )

    def post(url, body, headers, timeout):
        vulnerability = {"id": "GHSA-mismatch"}
        if affected is not None:
            vulnerability["affected"] = affected
        return json.dumps({"results": [{"vulns": [vulnerability]}]}).encode()

    assert scan_dependencies(path.parent, client=OsvClient(post=post)) == []


def test_osv_advisory_with_matching_identity_preserves_metadata(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}), encoding="utf-8"
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-matched",
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.21"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                                "references": [{"url": "https://example.test/matched"}],
                            }
                        ]
                    }
                ]
            }
        ).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(post=post))

    assert len(findings) == 1
    assert findings[0].affected_versions == ("ECOSYSTEM: introduced=0, fixed=4.17.21",)
    assert findings[0].fixed_versions == ("4.17.21",)
    assert findings[0].references == ("https://example.test/matched",)


def test_osv_aliases_are_deduplicated_and_metadata_is_merged(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}), encoding="utf-8"
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-equivalent",
                                "aliases": ["CVE-2026-0001"],
                                "severity": [{"type": "CVSS_V3", "score": "score-a"}],
                                "database_specific": {"severity": "HIGH"},
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.21"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                                "references": [{"url": "https://example.test/a"}],
                            },
                            {
                                "id": "PYSEC-equivalent",
                                "aliases": ["CVE-2026-0001"],
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.22"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                                "references": [{"url": "https://example.test/b"}],
                            },
                            {
                                "id": "GHSA-unrelated",
                                "aliases": ["CVE-2026-0002"],
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.23"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            },
                        ]
                    }
                ]
            }
        ).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(post=post))

    assert len(findings) == 2
    merged = next(finding for finding in findings if finding.vulnerability_id == "CVE-2026-0001")
    assert merged.aliases == ("GHSA-equivalent", "PYSEC-equivalent")
    assert merged.severity == "HIGH"
    assert merged.affected_versions == (
        "ECOSYSTEM: introduced=0, fixed=4.17.21",
        "ECOSYSTEM: introduced=0, fixed=4.17.22",
    )
    assert merged.fixed_versions == ("4.17.21", "4.17.22")
    assert merged.references == ("https://example.test/a", "https://example.test/b")


def test_package_version_fields_omit_git_ranges_and_keep_all_ecosystem_fixes(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}), encoding="utf-8"
    )

    def post(url, body, headers, timeout):
        return json.dumps(
            {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-ranges",
                                "affected": [
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [
                                            {
                                                "type": "GIT",
                                                "events": [
                                                    {"introduced": "abc"},
                                                    {"fixed": "git-fixed"},
                                                ],
                                            },
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.21"},
                                                    {"introduced": "4.17.21"},
                                                    {"fixed": "4.17.22"},
                                                ],
                                            },
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
        ).encode()

    finding = scan_dependencies(path.parent, client=OsvClient(post=post))[0]

    assert finding.affected_versions == (
        "ECOSYSTEM: introduced=0, fixed=4.17.21, introduced=4.17.21, fixed=4.17.22",
    )
    assert finding.fixed_versions == ("4.17.21", "4.17.22")
    assert all(
        "git" not in value.lower() and "abc" not in value for value in finding.fixed_versions
    )


@pytest.mark.parametrize(
    "order",
    [
        (0, 1, 2),
        (2, 0, 1),
        (1, 2, 0),
    ],
)
def test_alias_merging_is_transitive_and_order_independent(order):
    findings = [
        _finding(vulnerability_id="GHSA-a", aliases=("CVE-a",)),
        _finding(vulnerability_id="GHSA-b", aliases=("CVE-b",)),
        _finding(vulnerability_id="GHSA-bridge", aliases=("CVE-a", "CVE-b")),
    ]

    merged = _merge_dependency_findings([findings[index] for index in order])

    assert len(merged) == 1
    assert merged[0].vulnerability_id == "CVE-a"
    assert merged[0].aliases == ("CVE-b", "GHSA-a", "GHSA-b", "GHSA-bridge")


def test_affected_data_requires_valid_version_evidence():
    dependency = Dependency("pkg", "1.5.0", "npm", "package-lock.json")
    package = {"package": {"name": "pkg", "ecosystem": "npm"}}

    for affected in [
        [package],
        [{**package, "ranges": []}],
        [{**package, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": 1}]}]}],
    ]:
        assert _affected_data({"affected": affected}, dependency)[2] is False
    open_range = {
        "affected": [
            {
                **package,
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            }
        ]
    }
    assert _affected_data(open_range, dependency)[2] is True

    inside = {
        "affected": [
            {
                **package,
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
                    }
                ],
            }
        ]
    }
    outside = {
        "affected": [
            {
                **package,
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.0.0"}, {"fixed": "3.0.0"}],
                    }
                ],
            }
        ]
    }
    assert _affected_data(inside, dependency)[2] is True
    assert _affected_data(outside, dependency)[2] is False

    explicit = {"affected": [{**package, "versions": ["1.5.0", "1.6.0"]}]}
    assert _affected_data(explicit, dependency)[2] is True


def test_later_fixed_events_do_not_extend_an_already_closed_range():
    dependency = Dependency("pkg", "4.17.21.1", "npm", "package-lock.json")
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "4.17.21"},
                            {"fixed": "4.17.22"},
                        ],
                    }
                ],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is False


@pytest.mark.parametrize(
    ("version", "introduced", "fixed"),
    [
        ("1.0rc1", "0", "1.0"),
        ("1.0.dev1", "0", "1.0"),
        ("1!1.0", "1!0", "2!0"),
    ],
)
def test_pypi_ranges_use_packaging_version_order(version, introduced, fixed):
    dependency = Dependency("pkg", version, "PyPI", "requirements.txt")
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": introduced}, {"fixed": fixed}],
                    }
                ],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is True


def test_pypi_explicit_versions_use_normalized_equality():
    dependency = Dependency("pkg", "1.0", "PyPI", "requirements.txt")
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "PyPI"},
                "versions": ["1.0.0"],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is True


@pytest.mark.parametrize(
    ("vulnerability_id", "introduced", "fixed"),
    [
        ("CVE-2020-28500", "4.0.0", "4.17.21"),
        ("CVE-2021-23337", "0", "4.17.21"),
        ("CVE-2026-4800", "4.0.0", "4.18.0"),
        ("CVE-2025-13465", "4.0.0", "4.17.23"),
    ],
)
def test_osv_semver_lodash_advisories_match_and_respect_fixed_boundary(
    vulnerability_id, introduced, fixed
):
    advisory = {
        "id": vulnerability_id,
        "affected": [
            {
                "package": {"name": "lodash", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": introduced},
                            {"fixed": fixed},
                        ],
                    }
                ],
            }
        ],
    }

    assert _affected_data(
        advisory,
        Dependency("lodash", "4.17.20", "npm", "package-lock.json"),
    )[2]
    assert not _affected_data(
        advisory,
        Dependency("lodash", fixed, "npm", "package-lock.json"),
    )[2]
    assert not _affected_data(
        advisory,
        Dependency("lodash", "4.18.0", "npm", "package-lock.json"),
    )[2]


def test_semver_ranges_are_not_applied_to_pypi():
    advisory = {
        "affected": [
            {
                "package": {"name": "example", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
            }
        ]
    }

    assert not _affected_data(
        advisory,
        Dependency("example", "1.0", "PyPI", "requirements.txt"),
    )[2]


def test_all_reviewed_lodash_semver_advisories_are_reported(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}),
        encoding="utf-8",
    )
    advisories = [
        {
            "id": vulnerability_id,
            "affected": [
                {
                    "package": {"name": "lodash", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": introduced}, {"fixed": fixed}],
                        }
                    ],
                }
            ],
        }
        for vulnerability_id, introduced, fixed in [
            ("CVE-2020-28500", "4.0.0", "4.17.21"),
            ("CVE-2021-23337", "0", "4.17.21"),
            ("CVE-2026-4800", "4.0.0", "4.18.0"),
            ("CVE-2025-13465", "4.0.0", "4.17.23"),
        ]
    ]

    def post(url, body, headers, timeout):
        return json.dumps({"results": [{"vulns": advisories}]}).encode()

    findings = scan_dependencies(path.parent, client=OsvClient(post=post))

    assert {finding.vulnerability_id for finding in findings} == {
        "CVE-2020-28500",
        "CVE-2021-23337",
        "CVE-2026-4800",
        "CVE-2025-13465",
    }


def test_npm_ranges_observe_prerelease_precedence_and_ignore_build_metadata():
    package = {"package": {"name": "pkg", "ecosystem": "npm"}}
    prerelease = _affected_data(
        {
            "affected": [
                {
                    **package,
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                        }
                    ],
                }
            ]
        },
        Dependency("pkg", "1.0.0-beta", "npm", "package-lock.json"),
    )
    stable = _affected_data(
        {
            "affected": [
                {
                    **package,
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                        }
                    ],
                }
            ]
        },
        Dependency("pkg", "1.0.0", "npm", "package-lock.json"),
    )
    build_metadata = _affected_data(
        {
            "affected": [{**package, "versions": ["1.0.0+other-build"]}],
        },
        Dependency("pkg", "1.0.0+installed-build", "npm", "package-lock.json"),
    )

    assert prerelease[2] is True
    assert stable[2] is False
    assert build_metadata[2] is True


def test_cargo_ranges_observe_prerelease_precedence():
    package = {"package": {"name": "serde", "ecosystem": "crates.io"}}
    events = [{"introduced": "0"}, {"fixed": "1.0.0"}]

    assert _affected_data(
        {"affected": [{**package, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]},
        Dependency("serde", "1.0.0-rc.1", "crates.io", "Cargo.lock"),
    )[2]
    assert not _affected_data(
        {"affected": [{**package, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]},
        Dependency("serde", "1.0.0", "crates.io", "Cargo.lock"),
    )[2]


def test_go_pseudo_versions_precede_stable_and_normalize_leading_v():
    package = {"package": {"name": "example.com/mod", "ecosystem": "Go"}}
    pseudo = _affected_data(
        {
            "affected": [
                {
                    **package,
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "v1.2.4"}],
                        }
                    ],
                }
            ]
        },
        Dependency(
            "example.com/mod",
            "v1.2.4-0.20240101000000-abcdefabcdef",
            "Go",
            "go.sum",
            resolved=False,
        ),
    )
    shorthand = _affected_data(
        {
            "affected": [
                {**package, "versions": ["v1.2.0"]},
            ]
        },
        Dependency(
            "example.com/mod",
            "v1.2",
            "Go",
            "go.sum",
            resolved=False,
        ),
    )

    assert pseudo[2] is True
    assert shorthand[2] is True


@pytest.mark.parametrize(
    ("version", "valid"),
    [
        ("v1.2.3", True),
        ("1.2.3", True),
        ("v1", True),
        ("v1.2", True),
        ("v1.2-rc1", False),
        ("v1.2+metadata", False),
        ("v1.2.3-rc.1", True),
        ("v1.2.3+metadata", True),
        ("v1.2.4-0.20240101000000-abcdefabcdef", True),
        ("v1.2.3-01", False),
        ("v01.2.3", False),
        ("v1.2.3+", False),
    ],
)
def test_go_semver_parser_matches_x_mod_validity(version, valid):
    assert (dependencies_module._parse_ecosystem_version("Go", version) is not None) is valid


def test_go_semver_comparison_matches_x_mod_boundaries():
    compare = dependencies_module._compare_ecosystem_versions

    assert compare("Go", "v1.2", "v1.2.0") == 0
    assert compare("Go", "v1.2.3-rc.1", "v1.2.3") == -1
    assert (
        compare(
            "Go",
            "v1.2.4-0.20240101000000-abcdefabcdef",
            "v1.2.4",
        )
        == -1
    )
    assert compare("Go", "v1.2.3+build-a", "v1.2.3+build-b") == 0
    assert compare("Go", "v1.2.3-01", "v1.2.3") is None


def test_go_limit_is_an_exclusive_upper_bound():
    package = {"package": {"name": "example.com/mod", "ecosystem": "Go"}}
    advisory = {
        "affected": [
            {
                **package,
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "v1.0.0"}, {"limit": "v1.2.0"}],
                    }
                ],
            }
        ]
    }

    assert _affected_data(
        advisory,
        Dependency("example.com/mod", "v1.1.0", "Go", "go.sum", resolved=False),
    )[2]
    assert not _affected_data(
        advisory,
        Dependency("example.com/mod", "v1.2.0", "Go", "go.sum", resolved=False),
    )[2]


def test_fixed_and_last_affected_boundaries_are_exclusive_and_inclusive():
    def matching(events, version):
        return _affected_data(
            {
                "affected": [
                    {
                        "package": {"name": "pkg", "ecosystem": "npm"},
                        "ranges": [{"type": "ECOSYSTEM", "events": events}],
                    }
                ]
            },
            Dependency("pkg", version, "npm", "package-lock.json"),
        )[2]

    assert matching(
        [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
        "1.0.0",
    )
    assert matching(
        [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
        "1.999.999",
    )
    assert not matching(
        [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
        "2.0.0",
    )
    assert matching(
        [{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}],
        "2.0.0",
    )
    assert not matching(
        [{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}],
        "2.0.1",
    )


@pytest.mark.parametrize(
    "events",
    [
        [{"fixed": "2.0.0"}],
        [{"introduced": "0"}, {"fixed": "2.0.0"}, {"fixed": "3.0.0"}],
        [{"introduced": "2.0.0"}, {"fixed": "1.0.0"}],
        [
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "1.5.0"},
            {"fixed": "3.0.0"},
        ],
        [{"introduced": "0"}, {"introduced": "1.0.0"}, {"fixed": "3.0.0"}],
        [
            {"introduced": "0"},
            {"fixed": "2.0.0"},
            {"introduced": "2.1.0"},
            {"last_affected": "3.0.0"},
        ],
        [
            {"introduced": "0"},
            {"last_affected": "2.0.0"},
            {"introduced": "2.0.0"},
            {"fixed": "3.0.0"},
        ],
    ],
)
def test_malformed_osv_event_sequences_fail_closed(events):
    dependency = Dependency("pkg", "2.5.0", "npm", "package-lock.json")
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is False


def test_open_introduced_range_is_valid_and_unbounded():
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}]}],
            }
        ]
    }

    assert _affected_data(
        advisory,
        Dependency("pkg", "9.0.0", "npm", "package-lock.json"),
    )[2]
    assert not _affected_data(
        advisory,
        Dependency("pkg", "0.9.9", "npm", "package-lock.json"),
    )[2]


@pytest.mark.parametrize(
    ("ecosystem", "package_name"),
    [("PyPI", "pkg"), ("npm", "pkg"), ("crates.io", "pkg"), ("Go", "pkg")],
)
@pytest.mark.parametrize("version", ["", "not-a-version"])
def test_invalid_installed_versions_never_match(ecosystem, package_name, version):
    dependency = Dependency(package_name, version, ecosystem, "lockfile")
    advisory = {
        "affected": [
            {
                "package": {"name": package_name, "ecosystem": ecosystem},
                "versions": [version],
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "9.0.0"}],
                    }
                ],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is False


@pytest.mark.parametrize(
    ("event_key", "event_value"),
    [("introduced", "invalid"), ("fixed", "invalid")],
)
def test_invalid_range_event_versions_never_match(event_key, event_value):
    dependency = Dependency("pkg", "1.5.0", "npm", "package-lock.json")
    events = (
        [{"introduced": event_value}, {"fixed": "9.0.0"}]
        if event_key == "introduced"
        else [{"introduced": "0"}, {"fixed": event_value}]
    )
    advisory = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ]
    }

    assert _affected_data(advisory, dependency)[2] is False


def test_explicit_versions_reject_malformed_or_unsupported_evidence():
    dependency = Dependency("pkg", "1.0.0", "npm", "package-lock.json")
    malformed = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "versions": ["1.0.0", "not-semver"],
            }
        ]
    }
    unsupported = {
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "unknown"},
                "versions": ["1.0.0"],
            }
        ]
    }

    assert _affected_data(malformed, dependency)[2] is False
    assert _affected_data(unsupported, Dependency("pkg", "1.0", "unknown", "lock"))[2] is False


def test_unavailable_semver_parser_fails_explicitly(monkeypatch):
    monkeypatch.setattr(dependencies_module, "semver", None)

    with pytest.raises(VersionParserUnavailable, match="required"):
        dependencies_module._parse_ecosystem_version("Go", "v1.2.3")


def test_git_ranges_are_excluded_for_cargo_and_go():
    for dependency in [
        Dependency("serde", "1.0.0", "crates.io", "Cargo.lock"),
        Dependency("example.com/mod", "v1.0.0", "Go", "go.sum", resolved=False),
    ]:
        affected, fixed, matched = _affected_data(
            {
                "affected": [
                    {
                        "package": {"name": dependency.name, "ecosystem": dependency.ecosystem},
                        "ranges": [
                            {
                                "type": "GIT",
                                "events": [{"introduced": "abc123"}, {"fixed": "def456"}],
                            }
                        ],
                    }
                ]
            },
            dependency,
        )
        assert (affected, fixed, matched) == ((), (), False)


def test_baseline_fingerprint_survives_canonical_id_change(tmp_path):
    baseline = tmp_path / "baseline.json"
    first = _finding(vulnerability_id="GHSA-test", aliases=("CVE-test",))
    equivalent = _finding(vulnerability_id="CVE-test", aliases=("GHSA-test",))

    assert first.fingerprint == equivalent.fingerprint
    write_baseline(baseline, [first])
    assert apply_baseline([equivalent], load_baseline(baseline)) == []


def test_osv_detail_identity_mismatch_is_rejected():
    def post(url, body, headers, timeout):
        return b'{"results": [{"vulns": [{"id": "GHSA-requested", "modified": "2026-01-01"}]}]}'

    def get(url, headers, timeout):
        return b'{"id": "GHSA-other", "affected": []}'

    with pytest.raises(OsvResponseError, match="mismatched vulnerability identity"):
        OsvClient(post=post, get=get).query_batch(
            [{"package": {"name": "pkg", "ecosystem": "npm"}, "version": "1.0.0"}]
        )
