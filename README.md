# Infrinx

Infrinx is a cybersecurity platform in development by Fable & Form.

The goal is to bring practical security analysis into one platform for
individual developers, teams, agencies, and businesses.

## Planned Capabilities

- Source code security analysis
- Dependency vulnerability detection
- Exposed secret detection
- Website and API security assessment
- Security findings and remediation guidance
- Local CLI and developer workflow integration
- Centralised project and scan management
- GitHub and CI/CD integration

Additional capabilities, including executable analysis and continuous
monitoring, will be explored as the platform develops.

## Development Status

Early development. Milestone 1 currently provides a local secret scanner; the
other capabilities listed above remain planned.

## Local scanning

Run the CLI from the repository root (or after installing the package in an
editable environment):

```powershell
python -m infrinx_cli.main scan .
python -m infrinx_cli.main scan . --format json --output report.json
python -m infrinx_cli.main scan . --format sarif --fail-on-findings
```

The scanner recursively checks common source and configuration files, rejects
a symlink or junction used as the project root, skips nested symlinks, ignores
files over 1 MiB by default, and never places complete credential values in
reports. Individual inaccessible, invalid UTF-8, or NUL-containing binary-like
files may be skipped. Use `--exclude-dir NAME` for project-specific generated
or vendored directories; directory-name exclusions are case-insensitive.

Implemented detection currently covers generic quoted secret assignments,
AWS access-key IDs, GitHub tokens, Slack tokens, Stripe keys, Google API keys,
and private-key PEM markers. These are heuristic detections and should be
reviewed by a developer; they are not a replacement for provider-side secret
revocation or a complete SAST/dependency scanner.

For CI, `--fail-on-findings` returns exit code 1 when findings are present and
`--format sarif` emits SARIF 2.1.0. Exit code 2 applies to project-level scan
failures and report-writing failures; individual file read failures may be
skipped.

## Repository

This repository contains the Infrinx platform source code.

## Maintained By

Fable & Form
https://fableandform.xyz
