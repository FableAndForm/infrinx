# Changelog

All notable changes to Infrinx are documented here.

## [0.1.0] - 2026-12-09

**Status: Early-development preview (Alpha).**

This is the first public preview of Infrinx, a local, CLI-first cybersecurity scanner from Fable & Form.

### Added

- Heuristic secret scanning with generic and provider-specific patterns, including AWS, GitHub, Slack, Stripe and Google API key formats.
- Private-key detection and redaction of detected secret values in reports.
- Dependency advisory matching through the OSV database for supported Python, JavaScript, Rust and Go dependency evidence.
- JSON and SARIF 2.1.0 report output.
- Dependency finding baselines for suppressing exact, previously reviewed matches.
- Recursive scanning with configurable directory exclusions.
- CLI exit behavior suitable for scripts and CI workflows.
- Source-installation instructions, contribution guidance, security reporting guidance and GitHub issue templates.
- Automated quality checks through GitHub Actions.

### Supported dependency evidence

- Python: exact-pinned requirements files, Poetry lockfiles and uv lockfiles.
- JavaScript: npm package-lock, pnpm lockfiles and supported Yarn lock records.
- Rust: Cargo.lock.
- Go: go.sum module references.

### Important limitations

- Secret detection is heuristic. False positives and false negatives are possible; findings do not verify whether a credential is valid, active or revoked.
- Dependency advisory retrieval requires network access to OSV.
- An advisory match does not establish that vulnerable code is reachable or exploitable in the scanned application.
- Go go.sum entries are unresolved module references and produce candidate advisory matches, not confirmation of the selected or installed module version.
- Git ranges are not evaluated as package-version ranges.
- The initial verification was performed on Windows with Python 3.12. Linux and macOS have source-install instructions but have not been independently verified for this preview.
- No standalone executables, hosted dashboard, broad source-code analysis, or web/API testing are included in this release.

### Installation

See [Installation](docs/installation.md) for platform-specific source installation instructions.

The project currently requires Python 3.12 or newer and is installed from source; no PyPI package, Docker image or standalone executable is published.

### Verification

The release commit's GitHub Actions Quality workflow completed successfully. The project test suite, Ruff lint/format checks, CLI smoke tests and wheel build were also reported passing during release preparation.
