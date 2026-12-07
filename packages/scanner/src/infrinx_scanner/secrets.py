"""Secret detection for source files."""

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    """A detected potential secret."""

    rule_id: str
    severity: str
    file_path: str
    line_number: int
    message: str
    redacted_value: str


SecretPattern = tuple[str, str, str, re.Pattern[str]]
SecretCandidate = tuple[str, str, str, re.Match[str], tuple[int, int]]
BINARY_CHECK_BYTES = 8_192


SECRET_PATTERNS: list[SecretPattern] = [
    (
        "INFRINX001",
        "high",
        "Generic API key or secret assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b"""
            r"""\s*[:=]\s*["']([^"'\s]{8,})["']"""
        ),
    ),
    (
        "INFRINX002",
        "critical",
        "Private key material",
        re.compile(r"-----BEGIN (?:[A-Z0-9-]+ )?PRIVATE KEY-----"),
    ),
    (
        "INFRINX003",
        "critical",
        "AWS access key ID",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    (
        "INFRINX004",
        "high",
        "GitHub personal access token",
        re.compile(r"\b((?:gh[pousr])_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "INFRINX005",
        "high",
        "Slack token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    (
        "INFRINX006",
        "high",
        "Stripe secret or restricted key",
        re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,})\b"),
    ),
    (
        "INFRINX007",
        "high",
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{30,})\b"),
    ),
]


def _redact(value: str) -> str:
    """Return a stable redaction that never includes the complete value."""

    if len(value) <= 4:
        return "[REDACTED]"
    return f"{value[:2]}{'*' * min(max(len(value) - 2, 6), 16)}"


def scan_file(
    file_path: Path,
    reported_path: str | None = None,
) -> list[Finding]:
    """Scan a single text file for potential exposed secrets."""

    findings: list[Finding] = []

    try:
        with file_path.open("rb") as source_file:
            prefix = source_file.read(BINARY_CHECK_BYTES)

            if b"\x00" in prefix:
                return findings

            content = (prefix + source_file.read()).decode("utf-8")
    except (OSError, UnicodeError):
        return findings

    display_path = reported_path or str(file_path)

    for line_number, line in enumerate(content.splitlines(), start=1):
        candidates: list[SecretCandidate] = []

        for rule_id, severity, message, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                secret_span = match.span(1) if match.lastindex else match.span()
                candidates.append((rule_id, severity, message, match, secret_span))

        provider_spans = [
            secret_span for rule_id, _, _, _, secret_span in candidates if rule_id != "INFRINX001"
        ]

        for rule_id, severity, message, match, secret_span in candidates:
            if rule_id == "INFRINX001" and any(
                secret_span[0] < provider_span[1] and provider_span[0] < secret_span[1]
                for provider_span in provider_spans
            ):
                continue

            if rule_id == "INFRINX002":
                redacted_value = "[REDACTED]"
            else:
                secret = match.group(1) if match.lastindex else match.group(0)
                redacted_value = _redact(secret)

            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    file_path=display_path,
                    line_number=line_number,
                    message=message,
                    redacted_value=redacted_value,
                )
            )

    return findings
