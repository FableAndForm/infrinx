# Milestone 1: reliable local scanning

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

Detection is heuristic and currently focuses on exposed credentials. It does
not yet validate credentials, scan dependency manifests against a vulnerability
database, perform source-code security analysis, or provide a hosted service.
Provider token formats change over time, so findings and exclusions should be
reviewed before using them as an enforcement gate.
