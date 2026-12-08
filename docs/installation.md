# Installing Infrinx from source

Infrinx is distributed as Python source initially. No PyPI package, Docker
container or standalone executable is required.

## Prerequisites

- Git
- Python 3.12 or newer
- `pip` and virtual-environment support
- Network access to `https://api.osv.dev` for dependency scanning

Other Python 3.12-compatible environments may work, but only available local
platform tests should be reported as verified.

## Windows

PowerShell:

```powershell
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
infrinx --help
```

If PowerShell blocks activation scripts:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

Command Prompt activation is also available:

```bat
.venv\Scripts\activate.bat
```

## Linux

```sh
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
infrinx --help
```

Install your distribution's Python virtual-environment support if
`python3 -m venv` reports missing modules.

## macOS

```sh
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
infrinx --help
```

Use Python 3.12 from the version manager or installer you already use.

## Verify the installation

```text
infrinx --help
infrinx scan .
```

The first command should list the `scan` subcommand and its options. The second
performs a local secret scan. Exit code 1 means findings were detected only
when `--fail-on-findings` is supplied; exit code 2 indicates a scan or report
failure.

## Scan usage

```text
infrinx scan .
infrinx scan . --dependency-scan
infrinx scan . --exclude-dir vendor
infrinx scan . --format json --output report.json
infrinx scan . --dependency-scan --format sarif --output report.sarif
```

Dependency scanning requires network access. It is opt-in and does not run
unless `--dependency-scan`, `--baseline`, or `--generate-baseline` is supplied.

## Baselines

```text
infrinx scan . --dependency-scan --generate-baseline .infrinx-baseline.json
infrinx scan . --dependency-scan --baseline .infrinx-baseline.json
infrinx scan . --dependency-scan --generate-baseline .infrinx-baseline.json --force-baseline
```

Do not combine `--baseline` and `--generate-baseline`.

## Uninstallation

Editable installation is local to the virtual environment:

```text
deactivate
```

Then remove the repository and `.venv` directory if you no longer need them.
For PowerShell:

```powershell
Remove-Item -Recurse -Force .venv
```

For Linux/macOS:

```sh
rm -rf .venv
```

## Common problems

- `infrinx` is not found: activate the virtual environment and ensure the
  editable install completed successfully.
- Python 3.11 or older: install Python 3.12 and use that interpreter.
- PowerShell activation is blocked: use process-scoped execution-policy
  relaxation or Command Prompt activation.
- Dependency scan reports a network error: verify HTTPS connectivity to OSV and
  proxy or firewall settings.
- A lockfile is rejected: inspect `infrinx`'s supported formats; malformed,
  unpinned or unsupported dependency evidence is intentionally not treated as
  clean.
- `pip` cannot build the editable package: upgrade `pip` and `setuptools`, then
  retry `python -m pip install -e .`.
