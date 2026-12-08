"""Recursive project scanning."""

import os
import stat
from collections.abc import Iterator
from pathlib import Path

from infrinx_scanner.secrets import Finding, scan_file

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".php",
    ".rb",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".properties",
    ".sh",
    ".bash",
    ".ps1",
    ".env",
}

SPECIAL_FILENAMES = {
    "cargo.lock",
    "dockerfile",
    "go.sum",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".gitconfig",
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
}

IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    "coverage",
    ".next",
}

MAX_FILE_SIZE = 1_048_576


def _is_link_like_path(path: Path) -> bool:
    """Return whether a path is a symlink or Windows junction."""

    if path.is_symlink():
        return True

    is_junction = getattr(os.path, "isjunction", None)
    if is_junction and is_junction(path):
        return True

    if os.name == "nt":
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        try:
            return bool(path.stat(follow_symlinks=False).st_file_attributes & reparse_point)
        except OSError:
            return False

    return False


def is_supported_file(file_path: Path) -> bool:
    """Return whether a file type is supported by the scanner."""

    name = file_path.name.lower()

    if name in SPECIAL_FILENAMES:
        return True

    if name == ".env" or name.startswith(".env."):
        return True
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return True

    return file_path.suffix.lower() in SUPPORTED_EXTENSIONS


def resolve_project_root(project_path: Path) -> Path:
    """Validate and resolve a project root without following a root link."""

    supplied_root = Path(project_path)

    if _is_link_like_path(supplied_root):
        raise ValueError(f"Project root must not be a symlink or junction: {project_path}")

    root = supplied_root.resolve()

    if not root.is_dir():
        raise NotADirectoryError(f"Project directory does not exist: {project_path}")

    return root


def iter_project_files(
    project_path: Path,
    max_file_size: int = MAX_FILE_SIZE,
    excluded_directories: set[str] | None = None,
) -> Iterator[tuple[Path, str]]:
    """Yield safe, supported project files and their root-relative paths."""

    root = resolve_project_root(project_path)

    if max_file_size < 0:
        raise ValueError("max_file_size must be non-negative")

    ignored_directories = {directory.casefold() for directory in IGNORED_DIRECTORIES} | {
        directory.casefold() for directory in (excluded_directories or set())
    }

    for current_dir, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_dir)

        directories[:] = sorted(
            directory
            for directory in directories
            if (
                directory.casefold() not in ignored_directories
                and not _is_link_like_path(current_path / directory)
            )
        )

        for filename in sorted(filenames):
            file_path = current_path / filename

            if _is_link_like_path(file_path) or not is_supported_file(file_path):
                continue

            try:
                if file_path.stat().st_size > max_file_size:
                    continue
            except OSError:
                continue

            yield file_path, file_path.relative_to(root).as_posix()


def scan_project(
    project_path: Path,
    max_file_size: int = MAX_FILE_SIZE,
    excluded_directories: set[str] | None = None,
) -> list[Finding]:
    """Recursively scan supported files inside a project directory."""

    findings: list[Finding] = []

    for file_path, relative_path in iter_project_files(
        project_path,
        max_file_size=max_file_size,
        excluded_directories=excluded_directories,
    ):
        findings.extend(scan_file(file_path, reported_path=relative_path))

    return findings
