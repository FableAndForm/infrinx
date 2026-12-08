# Infrinx Preview 0.1 demonstration

This small project demonstrates the currently implemented Infrinx secret and
dependency scanners. Every credential-like value in this example is synthetic
and intentionally nonfunctional.

## Prerequisites

- Windows PowerShell
- Python 3.12 or newer
- Network access to `https://api.osv.dev` for dependency scanning

From the Infrinx repository root, install the local package in an isolated
environment:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

## Run the demonstration

Scan the synthetic secrets only:

```powershell
infrinx scan .\examples\demo-project --format text
```

Scan both dependency projects through the parent directory:

```powershell
infrinx scan .\examples\demo-project --dependency-scan --format text
```

The dependency scan queries OSV.dev. To save reports:

```powershell
infrinx scan .\examples\demo-project --dependency-scan --format json --output .\demo.json
infrinx scan .\examples\demo-project --dependency-scan --format sarif --output .\demo.sarif
```

Generate and use a dependency baseline:

```powershell
infrinx scan .\examples\demo-project --generate-baseline .\demo-baseline.json
infrinx scan .\examples\demo-project --baseline .\demo-baseline.json --fail-on-findings
```

Baseline generation is explicit and will not overwrite an existing file unless
`--force-baseline` is supplied.

## Expected findings

`python-project/sample.py` contains fake values that exercise:

- `INFRINX003`, a synthetic AWS access-key ID;
- `INFRINX004`, a synthetic GitHub token; and
- `INFRINX001`, a generic quoted API-key assignment.

Reports contain redacted secret values only; the complete synthetic values are
never emitted. The Python project pins `urllib3==1.26.3`. OSV currently reports
`PYSEC-2021-59` for this version, with an ecosystem fix at `1.26.4`.

The JavaScript project pins `lodash==4.17.20`. OSV currently reports
`GHSA-35jh-r3h4-6jhm` for this version, with a fix at `4.17.21`.

The exact advisory set can change as OSV updates. A network failure or malformed
OSV response is reported as a scan failure, not as a clean dependency scan.

## Limitations

- Dependency scanning supports the lockfile and exact-requirement formats
  implemented by this Milestone 1.1 release.
- `go.sum` records are unresolved module references and any OSV matches are
  candidate advisories, not confirmed installed vulnerabilities.
- The secret rules are heuristic and do not replace provider-side revocation.
- No package installation or code execution is required for this demo.
