# Contributing to Infrinx

Thank you for considering a contribution. Small, focused changes are preferred.

## Development environment

```sh
git clone https://github.com/FableAndForm/infrinx.git
cd infrinx
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m pip install pytest ruff
```

On Windows PowerShell, use `py -3.12 -m venv .venv` and
`.venv\Scripts\Activate.ps1`.

## Tests and quality checks

```text
python -m pytest -v
python -m ruff check .
python -m ruff format --check .
git diff --check
```

Add a focused regression test before changing parser or evaluator behavior.
Do not weaken existing tests or mark security behavior as passing without
evidence.

## Pull requests

- Keep changes scoped to one bug or capability.
- Preserve existing CLI, report, baseline and exit-code behavior.
- Add or update tests for behavior changes.
- Add documentation for public behavior or installation changes.
- Do not commit generated reports, virtual environments or secrets.
- Run the quality commands before opening the pull request.
- Describe what was changed, how it was tested, and any known limitations.

## Bug reports

Include the Infrinx version or commit, operating system, Python version,
command executed, relevant sanitized input, actual behavior and expected
behavior. Do not include credentials, private source excerpts or OSV tokens.

## Responsible security vulnerability reporting

Use GitHub's private vulnerability reporting/Security Advisory flow for a
security issue affecting Infrinx if that flow is enabled for the repository.
Do not publish exploit details or sensitive proof-of-work publicly before a
fix is available.

No separate verified security contact email is published in this repository.
If private vulnerability reporting is unavailable, open a minimal issue stating
that a security report needs private handling; do not place credentials or
exploit details in the issue.
