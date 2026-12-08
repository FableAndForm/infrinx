# Milestone 1.1: reliable local scanning and dependency intelligence

The first increment of Infrinx is intentionally local and read-only. It scans
supported text/configuration files without executing project code or following
nested symlinks. A symlink or junction supplied as the project root is
rejected.

## Safety behavior

- Secret values are represented only by a short prefix plus masking in the
  in-memory finding model; JSON and SARIF reports omit the value entirely.
- Files containing a NUL byte in the first 8 KiB, unreadable files, and files
  with invalid UTF-8 are skipped.
- Files larger than the configured limit (1 MiB by default) are skipped.
- Common VCS, virtual-environment, dependency, cache, build, and coverage
  directories are excluded.
- Symlinked files and directories are skipped to avoid scanning outside the
  selected project root.
- Directory-name exclusions, including `--exclude-dir`, are case-insensitive
  and apply recursively.

Individual file read or stat failures are skipped rather than causing the
whole scan to fail. CLI exit code 2 is reserved for project-level scan
failures and report-writing failures.

## Current limitations

## Dependency scanning

Dependency scanning is opt-in and uses the OSV.dev batch API over HTTPS. The
client has an explicit timeout, injectable HTTP transport, and fails closed on
connection errors, HTTP errors, rate limiting, malformed JSON, or mismatched
batch responses.

OSV ecosystem version ranges are compared locally using the declared
`packaging` and `semver` runtime dependencies. PyPI requirements pins use
`packaging.version.Version` and PEP 440, including epochs and development
releases. npm and Cargo use SemVer precedence, and OSV `SEMVER` ranges are
handled for npm, Cargo, and Go with their ecosystem parser. Go normalizes the
optional leading `v` as an intentional extension to
`golang.org/x/mod/semver`; `vMAJOR` and `vMAJOR.MINOR` shorthand is accepted
only without prerelease/build suffixes. Missing parser dependencies fail the
scan rather than activating a fallback comparator. Parsing and comparison
need no network, Docker, or external service, but querying OSV and retrieving
vulnerability details still requires network access; no offline advisory
cache is provided.

The implemented parsers support:

- exact-pinned `requirements.txt` and `requirements-*.txt`, `poetry.lock`, and
  `uv.lock` for PyPI;
- `package-lock.json`, `pnpm-lock.yaml`, and version-bearing Yarn lockfiles for
  npm;
- `Cargo.lock` for crates.io; and
- `go.sum` module references for Go; OSV matches remain candidate advisories, not confirmed installed vulnerabilities.

Poetry and uv lockfiles take precedence only over requirements files in the
same project directory. Requirements files in nested or sibling project
directories are not suppressed by an unrelated lockfile. Only exact pins with
supported extras and environment markers are accepted; compound constraints,
direct URLs, VCS references, and malformed or unpinned requirements are
rejected.

OSV findings retain the vulnerability ID, package, ecosystem, installed
version, affected range text, fixed versions, references, and a deterministic
fingerprint. Severity is left unset unless OSV provides a recognized severity;
uninterpreted advisory scores are preserved without being converted into an
invented severity. go.sum records are unresolved module references because
this implementation does not invoke Go tooling or infer the selected module
from checksums.

Baselines are versioned JSON files containing exact dependency finding
fingerprints. Generation is explicit and refuses to overwrite an existing file
unless `--force-baseline` is supplied. Comparing against a baseline suppresses
only exact matches; package-version or vulnerability-ID changes remain visible.

Detection is heuristic and currently focuses on exposed credentials and known
dependency advisories. It does not yet validate credentials, perform source-
code security analysis, or provide a hosted service.
Provider token formats change over time, so findings and exclusions should be
reviewed before using them as an enforcement gate.
