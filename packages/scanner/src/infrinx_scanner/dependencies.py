"""Dependency lockfile parsing and vulnerability finding construction."""

import json
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

try:
    import semver
except ModuleNotFoundError:
    semver = None

from packaging.version import InvalidVersion, Version

from infrinx_scanner.osv import OsvClient
from infrinx_scanner.project import iter_project_files


class DependencyParseError(ValueError):
    """A supported dependency file could not be parsed safely."""


class VersionParserUnavailable(ValueError):
    """A required ecosystem version parser is unavailable."""


@dataclass(frozen=True)
class Dependency:
    """A resolved dependency extracted from a supported lockfile."""

    name: str
    version: str
    ecosystem: str
    file_path: str
    line_number: int = 1
    resolved: bool = True
    marker: str | None = None


@dataclass(frozen=True)
class DependencyFinding:
    """A vulnerability reported by OSV for one resolved dependency."""

    rule_id: str
    severity: str | None
    file_path: str
    line_number: int
    message: str
    vulnerability_id: str
    package_name: str
    ecosystem: str
    installed_version: str
    affected_versions: tuple[str, ...]
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]
    fingerprint: str
    resolved: bool = True
    severity_scores: tuple[str, ...] = ()
    marker: str | None = None
    aliases: tuple[str, ...] = ()


def dependency_fingerprint(
    vulnerability_id: str,
    package_name: str,
    ecosystem: str,
    installed_version: str,
    file_path: str,
    aliases: Iterable[str] = (),
) -> str:
    """Create a deterministic identity for an exact accepted dependency finding."""

    identifiers = sorted({vulnerability_id, *aliases})
    identity = "\x1f".join(
        ("\x1e".join(identifiers), package_name, ecosystem, installed_version, file_path)
    )
    return sha256(identity.encode("utf-8")).hexdigest()


def _normalise_python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _unique_dependencies(dependencies: list[Dependency]) -> list[Dependency]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Dependency] = []
    for dependency in dependencies:
        key = (dependency.name, dependency.version, dependency.ecosystem, dependency.file_path)
        if key not in seen:
            seen.add(key)
            unique.append(dependency)
    return unique


_MARKER_TOKEN = re.compile(
    r"\s*(?:(and|or|not|in|===|==|!=|<=|>=|<|>|\(|\))|"
    r"([A-Za-z_][A-Za-z0-9_]*)|(\"(?:[^\"\\]|\\.)*\"|'[^']*'))"
)
_MARKER_VARIABLES = {
    "python_version",
    "python_full_version",
    "sys_platform",
    "platform_system",
    "platform_machine",
    "implementation_name",
    "implementation_version",
    "os_name",
    "extra",
}
_MARKER_OPERATORS = {"===", "==", "!=", "<=", ">=", "<", ">", "in", "not in"}


def _valid_environment_marker(marker: str) -> bool:
    tokens: list[str] = []
    position = 0
    while position < len(marker):
        match = _MARKER_TOKEN.match(marker, position)
        if not match:
            return False
        tokens.append(next(value for value in match.groups() if value is not None))
        position = match.end()
    cursor = 0

    def parse_expression() -> bool:
        nonlocal cursor
        if not parse_term():
            return False
        while cursor < len(tokens) and tokens[cursor] == "or":
            cursor += 1
            if not parse_term():
                return False
        return True

    def parse_term() -> bool:
        nonlocal cursor
        if not parse_factor():
            return False
        while cursor < len(tokens) and tokens[cursor] == "and":
            cursor += 1
            if not parse_factor():
                return False
        return True

    def parse_factor() -> bool:
        nonlocal cursor
        if cursor < len(tokens) and tokens[cursor] == "(":
            cursor += 1
            if not parse_expression() or cursor >= len(tokens) or tokens[cursor] != ")":
                return False
            cursor += 1
            return True
        if cursor + 2 >= len(tokens):
            return False
        variable, operator = tokens[cursor], tokens[cursor + 1]
        value_index = cursor + 2
        if operator == "not" and value_index < len(tokens) and tokens[value_index] == "in":
            operator = "not in"
            value_index += 1
        if variable not in _MARKER_VARIABLES or operator not in _MARKER_OPERATORS:
            return False
        if value_index >= len(tokens) or not (
            tokens[value_index].startswith("'") or tokens[value_index].startswith('"')
        ):
            return False
        cursor = value_index + 1
        return True

    return bool(tokens) and parse_expression() and cursor == len(tokens)


def _parse_requirements(path: Path, reported_path: str) -> list[Dependency]:
    dependencies: list[Dependency] = []
    exact_requirement = re.compile(
        r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(?:===|==)\s*([^\s;,]+)\s*(?:;\s*.+)?$"
    )
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            raise DependencyParseError(
                f"Unsupported requirement directive at {reported_path}:{line_number}"
            )
        match = exact_requirement.fullmatch(line)
        if not match:
            raise DependencyParseError(
                f"Unsupported or unpinned requirement at {reported_path}:{line_number}"
            )
        try:
            Version(match.group(2))
        except InvalidVersion as error:
            raise DependencyParseError(
                f"Invalid requirement version at {reported_path}:{line_number}"
            ) from error
        marker = line.split(";", 1)[1].strip() if ";" in line else None
        if marker and not _valid_environment_marker(marker):
            raise DependencyParseError(
                f"Invalid environment marker at {reported_path}:{line_number}"
            )
        dependencies.append(
            Dependency(
                _normalise_python_name(match.group(1)),
                match.group(2),
                "PyPI",
                reported_path,
                line_number,
                marker=marker,
            )
        )

    return dependencies


def _parse_toml_packages(path: Path, reported_path: str, ecosystem: str) -> list[Dependency]:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise DependencyParseError(f"Could not parse dependency file: {reported_path}") from error

    packages = document.get("package")
    if not isinstance(packages, list):
        raise DependencyParseError(f"Dependency file has no package records: {reported_path}")

    dependencies: list[Dependency] = []
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            raise DependencyParseError(f"Invalid package record: {reported_path}")
        if not isinstance(package.get("version"), str):
            raise DependencyParseError(f"Package record has no version: {reported_path}")
        dependencies.append(
            Dependency(package["name"], package["version"], ecosystem, reported_path)
        )
    return _unique_dependencies(dependencies)


def _package_name_from_node_modules(path_name: str) -> str | None:
    marker = "node_modules/"
    if marker not in path_name:
        return None
    remainder = path_name.rsplit(marker, 1)[1]
    if remainder.startswith("@"):
        parts = remainder.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else None
    return remainder.split("/", 1)[0]


def _parse_package_lock(path: Path, reported_path: str) -> list[Dependency]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise DependencyParseError(f"Could not parse dependency file: {reported_path}") from error

    if not isinstance(document, dict):
        raise DependencyParseError(f"Invalid package-lock document: {reported_path}")

    dependencies: list[Dependency] = []
    packages = document.get("packages")
    if packages is not None:
        if not isinstance(packages, dict):
            raise DependencyParseError(f"Invalid packages structure: {reported_path}")
        for package_path, package in packages.items():
            if not isinstance(package_path, str) or not isinstance(package, dict):
                raise DependencyParseError(f"Invalid package record: {reported_path}")
            if package_path == "":
                continue
            name = _package_name_from_node_modules(package_path)
            if not name or not isinstance(package.get("version"), str):
                raise DependencyParseError(f"Invalid package record: {reported_path}")
            dependencies.append(Dependency(name, package["version"], "npm", reported_path))

    def visit_legacy(records: object) -> None:
        if records is None:
            return
        if not isinstance(records, dict):
            raise DependencyParseError(f"Invalid legacy dependencies structure: {reported_path}")
        for name, package in records.items():
            if not isinstance(name, str) or not isinstance(package, dict):
                raise DependencyParseError(f"Invalid legacy dependency record: {reported_path}")
            if not isinstance(package.get("version"), str):
                raise DependencyParseError(f"Legacy dependency has no version: {reported_path}")
            dependencies.append(Dependency(name, package["version"], "npm", reported_path))
            visit_legacy(package.get("dependencies"))

    visit_legacy(document.get("dependencies"))
    return _unique_dependencies(dependencies)


def _parse_pnpm_selector(selector: str) -> tuple[str, str] | None:
    selector = selector.strip().strip("'\"").lstrip("/").split("(", 1)[0]
    if "@" not in selector[1:]:
        return None
    split_at = selector.rfind("@")
    name = selector[:split_at]
    version = selector[split_at + 1 :].split("_", 1)[0]
    if not name or not version:
        return None
    return name, version


def _parse_pnpm_lock(path: Path, reported_path: str) -> list[Dependency]:
    lines = path.read_text(encoding="utf-8").splitlines()
    in_packages = False
    selectors: list[tuple[str, int]] = []
    for line_number, line in enumerate(lines, 1):
        if line.strip() == "packages:":
            in_packages = True
            continue
        if in_packages and line and not line[0].isspace():
            break
        if in_packages and len(line) - len(line.lstrip()) == 2 and line.rstrip().endswith(":"):
            selector = line.strip()[:-1]
            parsed = _parse_pnpm_selector(selector)
            if parsed:
                selectors.append((selector, line_number))

    if not selectors:
        raise DependencyParseError(f"No supported package records found: {reported_path}")

    dependencies = [
        Dependency(name, version, "npm", reported_path, line_number)
        for selector, line_number in selectors
        if (parsed := _parse_pnpm_selector(selector))
        for name, version in [parsed]
    ]
    return _unique_dependencies(dependencies)


def _parse_yarn_selector(selector: str) -> str | None:
    selector = selector.strip().strip("'\"")
    if selector.startswith("__metadata"):
        return None
    if "@" not in selector[1:]:
        return None
    split_at = selector.rfind("@")
    return selector[:split_at]


def _parse_yarn_lock(path: Path, reported_path: str) -> list[Dependency]:
    lines = path.read_text(encoding="utf-8").splitlines()
    dependencies: list[Dependency] = []
    current_selectors: list[str] = []
    current_line = 1
    version: str | None = None

    def flush() -> None:
        if version is None:
            if current_selectors:
                raise DependencyParseError(f"Lock record has no version: {reported_path}")
            return
        for selector in current_selectors:
            name = _parse_yarn_selector(selector)
            if name:
                dependencies.append(Dependency(name, version, "npm", reported_path, current_line))

    for line_number, line in enumerate(lines + [""], 1):
        is_record = bool(line and not line[0].isspace() and line.rstrip().endswith(":"))
        if is_record:
            flush()
            raw_selectors = line.rstrip()[:-1]
            current_selectors = [part.strip() for part in raw_selectors.split(",")]
            current_line = line_number
            version = None
            continue
        match = re.match(r'^\s+version(?:\s+|:\s*)["\']?([^"\'\s]+)["\']?', line)
        if match:
            version = match.group(1)

    flush()

    if not dependencies:
        raise DependencyParseError(f"No supported package records found: {reported_path}")
    return _unique_dependencies(dependencies)


def _parse_go_sum(path: Path, reported_path: str) -> list[Dependency]:
    dependencies: list[Dependency] = []
    pattern = re.compile(r"^(\S+)\s+(v\S+?)(?:/go\.mod)?\s+h1:")
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = pattern.match(line.strip())
        if match:
            dependencies.append(
                Dependency(
                    match.group(1),
                    match.group(2),
                    "Go",
                    reported_path,
                    line_number,
                    resolved=False,
                )
            )
    if not dependencies:
        raise DependencyParseError(f"No supported module records found: {reported_path}")
    return _unique_dependencies(dependencies)


def parse_dependency_file(path: Path, reported_path: str | None = None) -> list[Dependency]:
    """Parse one supported dependency file into resolved package records."""

    display_path = reported_path or path.name
    name = path.name.lower()
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return _parse_requirements(path, display_path)
    if name == "poetry.lock":
        return _parse_toml_packages(path, display_path, "PyPI")
    if name == "uv.lock":
        return _parse_toml_packages(path, display_path, "PyPI")
    if name == "cargo.lock":
        return _parse_toml_packages(path, display_path, "crates.io")
    if name == "package-lock.json":
        return _parse_package_lock(path, display_path)
    if name == "pnpm-lock.yaml":
        return _parse_pnpm_lock(path, display_path)
    if name == "yarn.lock":
        return _parse_yarn_lock(path, display_path)
    if name == "go.sum":
        return _parse_go_sum(path, display_path)
    raise DependencyParseError(f"Unsupported dependency file: {display_path}")


DEPENDENCY_FILENAMES = {
    "poetry.lock",
    "uv.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.lock",
    "go.sum",
}


def _is_dependency_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        name in DEPENDENCY_FILENAMES
        or name == "requirements.txt"
        or (name.startswith("requirements-") and name.endswith(".txt"))
    )


def _is_requirements_file(path: Path) -> bool:
    name = path.name.lower()
    return name == "requirements.txt" or (
        name.startswith("requirements-") and name.endswith(".txt")
    )


_GO_VERSION = re.compile(r"^v(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){0,2}$")
_GO_VERSION_WITH_SUFFIX = re.compile(
    r"^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _parse_ecosystem_version(ecosystem: str, value: str) -> object | None:
    """Parse a version using its ecosystem's precedence rules."""

    if not isinstance(value, str) or not value or value != value.strip():
        return None

    ecosystem_name = ecosystem.casefold()
    if ecosystem_name == "pypi":
        try:
            return Version(value)
        except (InvalidVersion, TypeError):
            return None

    if ecosystem_name not in {"npm", "crates.io", "go"}:
        return None
    if semver is None:
        raise VersionParserUnavailable(
            "The semver package is required to compare npm, Cargo, and Go versions"
        )

    try:
        if ecosystem_name in {"npm", "crates.io"}:
            return semver.Version.parse(value)
        go_version = value if value.startswith("v") else f"v{value}"
        if not (_GO_VERSION.fullmatch(go_version) or _GO_VERSION_WITH_SUFFIX.fullmatch(go_version)):
            return None

        # Go permits shorthand only without prerelease or build suffixes.
        version = go_version[1:]
        core, separator, metadata = version.partition("+")
        core, prerelease_separator, prerelease = core.partition("-")
        components = core.split(".")
        components.extend(["0"] * (3 - len(components)))
        normalized = ".".join(components)
        if prerelease_separator:
            normalized += f"-{prerelease}"
        if separator:
            normalized += f"+{metadata}"
        return semver.Version.parse(normalized)
    except (ValueError, TypeError):
        return None


def _compare_ecosystem_versions(ecosystem: str, left: str, right: str) -> int | None:
    """Compare two versions, returning None when the ecosystem cannot parse them."""

    left_version = _parse_ecosystem_version(ecosystem, left)
    right_version = _parse_ecosystem_version(ecosystem, right)
    if left_version is None or right_version is None:
        return None
    if ecosystem.casefold() == "pypi":
        if not isinstance(left_version, Version) or not isinstance(right_version, Version):
            return None
        return (left_version > right_version) - (left_version < right_version)
    if semver is None:
        raise VersionParserUnavailable(
            "The semver package is required to compare npm, Cargo, and Go versions"
        )
    if not isinstance(left_version, semver.Version) or not isinstance(
        right_version, semver.Version
    ):
        return None
    return left_version.compare(right_version)


def _affected_data(
    vulnerability: dict[str, object], dependency: Dependency
) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    """Return matching package metadata only when native version evidence proves impact."""

    def range_affects_version(version_range: dict[str, object]) -> bool:
        range_type = version_range.get("type")
        events = version_range.get("events")
        if not isinstance(range_type, str):
            return False
        range_type = range_type.casefold()
        ecosystem_name = dependency.ecosystem.casefold()
        if range_type == "ecosystem":
            pass
        elif range_type == "semver" and ecosystem_name in {"npm", "crates.io", "go"}:
            pass
        else:
            return False
        if not isinstance(events, list) or not events:
            return False
        intervals: list[tuple[str | None, str | None, bool]] = []
        start: str | None = None
        active = False
        previous_end: str | None = None
        previous_end_inclusive = False
        saw_fixed = False
        saw_last_affected = False
        for index, event in enumerate(events):
            if not isinstance(event, dict) or len(event) != 1:
                return False
            key, value = next(iter(event.items()))
            if key not in {"introduced", "fixed", "last_affected", "limit"}:
                return False
            if not isinstance(value, str) or not value:
                return False
            if key == "introduced":
                if active:
                    return False
                if value == "0":
                    if previous_end is not None:
                        return False
                    start = None
                else:
                    if _parse_ecosystem_version(dependency.ecosystem, value) is None:
                        return False
                    if previous_end is not None:
                        comparison = _compare_ecosystem_versions(
                            dependency.ecosystem, value, previous_end
                        )
                        if comparison is None or comparison < 0:
                            return False
                        if comparison == 0 and previous_end_inclusive:
                            return False
                    start = value
                active = True
                continue

            if index == 0 or not active:
                return False
            if key == "fixed":
                saw_fixed = True
            elif key == "last_affected":
                saw_last_affected = True
            if saw_fixed and saw_last_affected:
                return False
            if _parse_ecosystem_version(dependency.ecosystem, value) is None:
                return False
            if start is not None:
                comparison = _compare_ecosystem_versions(dependency.ecosystem, value, start)
                if comparison is None or comparison < 0:
                    return False
            intervals.append((start, value, key == "last_affected"))
            previous_end = value
            previous_end_inclusive = key == "last_affected"
            active = False
            start = None

        if active:
            intervals.append((start, None, False))
        if not intervals:
            return False

        for interval_start, interval_end, inclusive_end in intervals:
            if interval_start is not None:
                comparison = _compare_ecosystem_versions(
                    dependency.ecosystem, dependency.version, interval_start
                )
                if comparison is None or comparison < 0:
                    continue
            if interval_end is None:
                return True
            comparison = _compare_ecosystem_versions(
                dependency.ecosystem, dependency.version, interval_end
            )
            if comparison is not None and (comparison < 0 or (inclusive_end and comparison == 0)):
                return True
        return False

    if _parse_ecosystem_version(dependency.ecosystem, dependency.version) is None:
        return (), (), False

    affected = vulnerability.get("affected")
    if not isinstance(affected, list):
        return (), (), False
    for package in affected:
        if not isinstance(package, dict):
            continue
        package_identity = package.get("package")
        if not isinstance(package_identity, dict):
            continue
        package_name = package_identity.get("name")
        ecosystem = package_identity.get("ecosystem")
        names_match = package_name == dependency.name
        if dependency.ecosystem == "PyPI" and isinstance(package_name, str):
            names_match = _normalise_python_name(package_name) == dependency.name
        if (
            not names_match
            or not isinstance(ecosystem, str)
            or ecosystem.casefold() != dependency.ecosystem.casefold()
        ):
            continue

        affected_ranges: list[str] = []
        fixed_versions: list[str] = []
        ranges = package.get("ranges")
        if isinstance(ranges, list):
            for version_range in ranges:
                if not isinstance(version_range, dict):
                    continue
                range_type = version_range.get("type")
                events = version_range.get("events")
                if (
                    isinstance(range_type, str)
                    and range_type.casefold() in {"ecosystem", "semver"}
                    and isinstance(events, list)
                    and range_affects_version(version_range)
                ):
                    event_parts = [
                        f"{key}={value}"
                        for event in events
                        if isinstance(event, dict)
                        for key, value in event.items()
                    ]
                    affected_ranges.append(f"{range_type}: {', '.join(event_parts)}")
                    fixed_versions.extend(
                        event["fixed"]
                        for event in events
                        if isinstance(event, dict) and isinstance(event.get("fixed"), str)
                    )
        versions = package.get("versions")
        if (
            isinstance(versions, list)
            and versions
            and all(
                isinstance(version, str)
                and _parse_ecosystem_version(dependency.ecosystem, version) is not None
                for version in versions
            )
        ):
            if any(
                _compare_ecosystem_versions(dependency.ecosystem, dependency.version, version) == 0
                for version in versions
            ):
                affected_ranges.append("versions: " + ", ".join(versions))
        if affected_ranges:
            return (
                tuple(dict.fromkeys(affected_ranges)),
                tuple(dict.fromkeys(fixed_versions)),
                True,
            )
    return (), (), False


def _vulnerability_ids(vulnerability: dict[str, object]) -> set[str]:
    vulnerability_id = vulnerability.get("id")
    identifiers = (
        {vulnerability_id} if isinstance(vulnerability_id, str) and vulnerability_id else set()
    )
    aliases = vulnerability.get("aliases")
    if isinstance(aliases, list):
        identifiers.update(alias for alias in aliases if isinstance(alias, str) and alias)
    return identifiers


def _primary_vulnerability_id(identifiers: set[str]) -> str:
    return min(identifiers)


def _merge_dependency_findings(findings: list[DependencyFinding]) -> list[DependencyFinding]:
    """Merge all connected advisory alias groups deterministically."""

    def combine(group: list[DependencyFinding]) -> DependencyFinding:
        first = group[0]
        all_identifiers = {
            identifier
            for finding in group
            for identifier in (finding.vulnerability_id, *finding.aliases)
        }
        primary = _primary_vulnerability_id(all_identifiers)
        severity_priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "MODERATE": 2, "LOW": 3}
        severity = min(
            (finding.severity for finding in group if finding.severity),
            key=lambda value: (severity_priority.get(value.upper(), 4), value),
            default=None,
        )
        resolved = all(finding.resolved for finding in group)
        message = (
            f"Dependency vulnerability {primary} in {first.package_name}@{first.installed_version}"
            if resolved
            else (
                f"Candidate advisory {primary} for unresolved Go module reference "
                f"{first.package_name}@{first.installed_version}; "
                "not a confirmed installed vulnerability"
            )
        )
        return DependencyFinding(
            rule_id=primary,
            severity=severity,
            file_path=first.file_path,
            line_number=first.line_number,
            message=message,
            vulnerability_id=primary,
            package_name=first.package_name,
            ecosystem=first.ecosystem,
            installed_version=first.installed_version,
            affected_versions=tuple(
                sorted({value for finding in group for value in finding.affected_versions})
            ),
            fixed_versions=tuple(
                sorted({value for finding in group for value in finding.fixed_versions})
            ),
            references=tuple(sorted({value for finding in group for value in finding.references})),
            fingerprint=dependency_fingerprint(
                primary,
                first.package_name,
                first.ecosystem,
                first.installed_version,
                first.file_path,
                all_identifiers - {primary},
            ),
            resolved=resolved,
            severity_scores=tuple(
                sorted({value for finding in group for value in finding.severity_scores})
            ),
            marker=sorted(
                (finding.marker for finding in group if finding.marker is not None),
                key=str,
            )[0]
            if any(finding.marker is not None for finding in group)
            else None,
            aliases=tuple(sorted(all_identifiers - {primary})),
        )

    merged: list[DependencyFinding] = []
    for finding in findings:
        identifiers = {finding.vulnerability_id, *finding.aliases}
        matching_indices = [
            index
            for index, existing in enumerate(merged)
            if (
                existing.file_path,
                existing.line_number,
                existing.package_name,
                existing.ecosystem,
                existing.installed_version,
            )
            == (
                finding.file_path,
                finding.line_number,
                finding.package_name,
                finding.ecosystem,
                finding.installed_version,
            )
            and identifiers.intersection({existing.vulnerability_id, *existing.aliases})
        ]
        if not matching_indices:
            merged.append(finding)
            continue
        group = [merged[index] for index in matching_indices] + [finding]
        merged = [
            existing for index, existing in enumerate(merged) if index not in matching_indices
        ]
        merged.append(combine(group))
    return sorted(
        merged,
        key=lambda finding: (
            finding.file_path,
            finding.line_number,
            finding.package_name,
            finding.ecosystem,
            finding.installed_version,
            finding.vulnerability_id,
        ),
    )


def _finding_from_vulnerability(
    dependency: Dependency,
    vulnerability: dict[str, object],
) -> DependencyFinding | None:
    vulnerability_id = vulnerability.get("id")
    if not isinstance(vulnerability_id, str) or not vulnerability_id:
        return None
    identifiers = _vulnerability_ids(vulnerability)
    primary_vulnerability_id = _primary_vulnerability_id(identifiers)
    severity_value: str | None = None
    database_specific = vulnerability.get("database_specific")
    if isinstance(database_specific, dict) and isinstance(database_specific.get("severity"), str):
        candidate = database_specific["severity"].strip().upper()
        if candidate in {"CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"}:
            severity_value = candidate
    severity_entries = vulnerability.get("severity")
    severity_scores = (
        tuple(
            entry["score"].strip()
            for entry in severity_entries
            if isinstance(entry, dict)
            and isinstance(entry.get("score"), str)
            and entry["score"].strip()
        )
        if isinstance(severity_entries, list)
        else ()
    )
    affected_ranges, fixed_versions, matched = _affected_data(vulnerability, dependency)
    if not matched:
        return None
    references_value = vulnerability.get("references")
    references = (
        tuple(
            reference["url"]
            for reference in references_value or []
            if isinstance(reference, dict) and isinstance(reference.get("url"), str)
        )
        if isinstance(references_value, list)
        else ()
    )
    if dependency.resolved:
        message = (
            f"Dependency vulnerability {vulnerability_id} in {dependency.name}@{dependency.version}"
        )
    else:
        message = (
            f"Candidate advisory {vulnerability_id} for unresolved Go module reference "
            f"{dependency.name}@{dependency.version}; not a confirmed installed vulnerability"
        )
    fingerprint = dependency_fingerprint(
        primary_vulnerability_id,
        dependency.name,
        dependency.ecosystem,
        dependency.version,
        dependency.file_path,
        identifiers - {primary_vulnerability_id},
    )
    return DependencyFinding(
        rule_id=primary_vulnerability_id,
        severity=severity_value,
        file_path=dependency.file_path,
        line_number=dependency.line_number,
        message=message,
        vulnerability_id=primary_vulnerability_id,
        package_name=dependency.name,
        ecosystem=dependency.ecosystem,
        installed_version=dependency.version,
        affected_versions=affected_ranges,
        fixed_versions=fixed_versions,
        references=references,
        fingerprint=fingerprint,
        resolved=dependency.resolved,
        severity_scores=severity_scores,
        marker=dependency.marker,
        aliases=tuple(sorted(identifiers - {primary_vulnerability_id})),
    )


def scan_dependencies(
    project_path: Path,
    client: OsvClient | None = None,
    max_file_size: int = 1_048_576,
    excluded_directories: set[str] | None = None,
) -> list[DependencyFinding]:
    """Parse project dependency files and query OSV in batches."""

    dependency_files: list[tuple[Path, str]] = []
    for path, reported_path in iter_project_files(
        project_path,
        max_file_size=max_file_size,
        excluded_directories=excluded_directories,
    ):
        if _is_dependency_file(path):
            dependency_files.append((path, reported_path))

    python_lockfile_directories = {
        path.parent.resolve()
        for path, _ in dependency_files
        if path.name.lower() in {"poetry.lock", "uv.lock"}
    }
    dependencies: list[Dependency] = []
    for path, reported_path in dependency_files:
        if _is_requirements_file(path) and path.parent.resolve() in python_lockfile_directories:
            continue
        dependencies.extend(parse_dependency_file(path, reported_path))

    if not dependencies:
        return []

    osv_client = client or OsvClient()
    queries = [
        {
            "package": {"name": dependency.name, "ecosystem": dependency.ecosystem},
            "version": dependency.version,
        }
        for dependency in dependencies
    ]
    results = osv_client.query_batch(queries)
    findings: list[DependencyFinding] = []
    for dependency, result in zip(dependencies, results, strict=True):
        vulnerabilities = result.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            raise DependencyParseError("OSV returned an invalid vulnerability list")
        for vulnerability in vulnerabilities:
            if isinstance(vulnerability, dict):
                finding = _finding_from_vulnerability(dependency, vulnerability)
                if finding:
                    findings.append(finding)
    return _merge_dependency_findings(findings)
