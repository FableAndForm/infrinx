"""Versioned dependency vulnerability baselines."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path

from infrinx_scanner.dependencies import DependencyFinding

BASELINE_VERSION = 1


class BaselineError(ValueError):
    """A baseline is missing, invalid, or unsupported."""


def load_baseline(path: Path) -> set[str]:
    """Load and validate baseline fingerprints."""

    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BaselineError(f"Could not read baseline: {path}") from error

    if not isinstance(document, dict) or document.get("version") != BASELINE_VERSION:
        raise BaselineError(f"Unsupported baseline version: {path}")

    fingerprints = document.get("findings")
    if not isinstance(fingerprints, list) or not all(
        isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
        for fingerprint in fingerprints
    ):
        raise BaselineError(f"Invalid baseline findings: {path}")

    return set(fingerprints)


def write_baseline(path: Path, findings: list[DependencyFinding], force: bool = False) -> None:
    """Write a deterministic baseline, refusing accidental overwrite by default."""

    if _is_unsafe_destination(path):
        raise BaselineError(f"Baseline destination must not be a symlink or reparse point: {path}")
    if path.exists() and not force:
        raise BaselineError(f"Baseline already exists: {path}")

    document = {
        "version": BASELINE_VERSION,
        "findings": sorted({finding.fingerprint for finding in findings}),
    }
    temporary_path: str | None = None
    try:
        file_descriptor, temporary_path = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        with os.fdopen(file_descriptor, "w", encoding="utf-8", newline="\n") as temporary:
            temporary.write(json.dumps(document, indent=2) + "\n")
            temporary.flush()
            os.fsync(temporary.fileno())
        if _is_unsafe_destination(path):
            raise BaselineError(f"Baseline destination became a symlink or reparse point: {path}")
        if force:
            os.replace(temporary_path, path)
        else:
            try:
                os.link(temporary_path, path)
            except FileExistsError as error:
                raise BaselineError(f"Baseline already exists: {path}") from error
            finally:
                if temporary_path is not None:
                    os.unlink(temporary_path)
        temporary_path = None
    except BaselineError:
        raise
    except (OSError, UnicodeError) as error:
        raise BaselineError(f"Could not write baseline: {path}") from error
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass


def _is_unsafe_destination(path: Path) -> bool:
    """Detect symlink-like destinations without following them."""

    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None and is_junction(path):
        return True
    if os.name == "nt":
        try:
            attributes = path.stat(follow_symlinks=False).st_file_attributes
        except (AttributeError, OSError):
            return False
        return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return False


def apply_baseline(
    findings: list[DependencyFinding], fingerprints: set[str]
) -> list[DependencyFinding]:
    """Suppress only exact dependency finding fingerprints."""

    return [finding for finding in findings if finding.fingerprint not in fingerprints]
