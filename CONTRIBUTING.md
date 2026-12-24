# Contributing

Thank you for your interest in improving `file-integrity-monitor`.

## Requirements and Principles

- **Platform & Runtime**: Linux and Python 3.11+.
- **Zero Runtime Dependencies**: Keep `integrity.py` strictly Python standard-library-only so deployment requires no external runtime packages.
- **Security & Reliability**: All file operations must avoid symlink traversal, clean up all file descriptors (`-W error::ResourceWarning`), validate untrusted inputs strictly, and avoid leaking stack traces or sensitive paths.
- **Licensing**: Repository contents remain governed by [LICENSE](LICENSE).

## Local Development Setup

```bash
git clone https://github.com/cuzzaintit321/file-integrity-monitor.git
cd file-integrity-monitor
python3 -m venv .venv
. .venv/bin/activate
pip install ruff bandit pytest
```

## Coding Standards

- Add type annotations and concise docstrings to functions and classes.
- Keep functions small, single-purpose, and readable with shallow nesting.
- Never suppress linter or Bandit findings without a documented technical justification.
- Include unit tests in `tests/test_integrity.py` for every bug fix, edge case, or feature.

## Verification Checklist

Run all checks locally before opening a pull request:

```bash
ruff check .
bandit -r integrity.py
python3 -W error::ResourceWarning -m unittest discover -s tests -v
bash -n publish.sh
python3 -m compileall -q .
python3 integrity.py --help
```

## Submitting Changes

1. Create a focused feature or hardening branch from `main`.
2. Ensure all CI checks (`lint-security` and `test` across Python 3.11–3.13) pass.
3. Open a pull request against `main` describing the change, threat/edge cases covered, and verification output.
