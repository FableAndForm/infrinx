# Infrinx

Infrinx is an open-source, CLI-first cybersecurity tool developed by Fable & Form.
It helps developers inspect projects for exposed secret patterns and known
dependency vulnerabilities from their local environment.

GitHub: https://github.com/FableAndForm/infrinx

## Current capabilities

- Local secret scanning of text and supported configuration files.
- Generic and provider-specific secret pattern detection.
- Dependency vulnerability matching using OSV for Python, JavaScript, Rust and Go.
- JSON and SARIF 2.1.0 reports.
- Versioned dependency finding baselines.
- Recursive project scanning with configurable directory exclusions.
- CLI exit codes suitable for scripts and CI systems.

## Important interpretation of findings

Secret scanning is heuristic. Rules can miss secrets and can produce false
positives. A finding identifies evidence worth reviewing, not verified credential
validity or provider-side revocation.

A dependency finding means that OSV reports known advisory evidence for a
resolved package and matching package range or explicit version. It does not
prove reachability or exploitability in the scanned application.

Go `go.sum` entries are unresolved module references because Infrinx does not
currently invoke Go tooling or infer the selected module version. Go matches are
candidate advisories, not confirmed installed vulnerabilities.

## Installation from source

Prerequisites:

- Git
- Python 3.12 or newer
- Internet access for OSV dependency advisory retrieval

Windows PowerShell:

```powershell
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
infrinx --help
```

Linux and macOS:

```sh
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
infrinx --help
```

See [Installation](docs/installation.md) for prerequisites, platform notes,
troubleshooting and uninstallation.

## Quick start

Scan secret patterns in the current project:

```text
infrinx scan .
```

Opt into dependency vulnerability matching:

```text
infrinx scan . --dependency-scan
```

Fail with exit code 1 when findings exist:

```text
infrinx scan . --dependency-scan --fail-on-findings
```

Exclude directory names recursively:

```text
infrinx scan . --exclude-dir vendor --exclude-dir generated
```

## Supported dependency formats

- Python: exact-pinned `requirements.txt` and `requirements-*.txt`, `poetry.lock`,
  and `uv.lock`
- JavaScript: `package-lock.json`, pnpm lockfiles, and supported Yarn lock records
- Rust: `Cargo.lock`
- Go: `go.sum` module references

Requirements and lockfile parsing are intentionally fail-closed. Unsupported,
unpinned or malformed dependency evidence is rejected rather than silently
presented as a clean package match.

## Reporting

Text is the default format. Structured reports are available in JSON and SARIF
2.1.0:

```text
infrinx scan . --format json --output report.json
infrinx scan . --dependency-scan --format json --output report.json
infrinx scan . --dependency-scan --format sarif --output report.sarif
```

Complete secret values are not written to reports. Severity is reported only
when OSV provides a recognized severity or database-specific level.

## Baselines

Generate an exact dependency finding baseline:

```text
infrinx scan . --dependency-scan --generate-baseline .infrinx-baseline.json
```

Apply it to suppress exact dependency matches:

```text
infrinx scan . --dependency-scan --baseline .infrinx-baseline.json
```

Use `--force-baseline` only when intentionally replacing an existing baseline.
Baselines suppress exact dependency fingerprints only; package, version and
vulnerability identity changes remain visible.

## Known limitations

- Secret detection is heuristic and may miss or misidentify credentials.
- Dependency matching requires network access to OSV.
- Reachability and exploitability are not established.
- Go `go.sum` findings remain unresolved candidates.
- Git ranges are not evaluated as package-version ranges.
- Standalone executables, hosted dashboards, broad source analysis and web/API
  testing are not implemented.
- Operating-system support is initially based on source installation and does
  not imply every platform has been independently tested.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Development, test, lint and pull request
expectations are documented there.

## License

Infrinx is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE)
and [NOTICE](NOTICE).

## Roadmap

Planned future work includes broader source-code analysis, web and API testing,
GitHub integrations, standalone Windows/Linux/macOS executables, CI/CD
integrations, and a hosted platform. These items are not current functionality
unless explicitly documented in this repository.
