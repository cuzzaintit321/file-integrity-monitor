# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-24

### Added
- `pyproject.toml` packaging metadata and Ruff/Bandit/pytest configuration while preserving zero third-party runtime dependencies.
- CLI flags `--version`, `--format {text,json}`, `--log-level {DEBUG,INFO,WARNING,ERROR}`, `--log-format {text,json}`, and `-v`/`--verbose`.
- `read_baseline()` safe baseline loader enforcing regular-file checks, UTF-8 decoding, 128 MiB size cap, duplicate JSON key rejection, and non-standard constant rejection (`NaN`/`Infinity`).
- Permission change details (`baseline_mode` and `current_mode` 4-digit octal strings) in `compare()` reports and human-readable `--format text` summaries.
- Expanded unit test suite (`tests/test_integrity.py`) covering symlink/inode swaps, FIFO handling, unreadable/vanished files, setuid/special permission bits, streaming chunked SHA-256 verification, traversal/tampered baseline validation, CLI exit codes, and structured JSON logging.
- Upgraded `.github/workflows/checks.yml` running `ruff`, `bandit`, `python -W error::ResourceWarning -m unittest discover -s tests -v`, `bash -n publish.sh`, `compileall`, and CLI `--help`/`--version` smoke checks across Python 3.11, 3.12, and 3.13.
- Documentation files: `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `docs/ARCHITECTURE.md`.

### Changed
- Replaced `os.walk` string-path traversal with an iterative `dir_fd` DFS traversal using `O_NOFOLLOW | O_DIRECTORY` on subdirectories and `O_NOFOLLOW | O_NONBLOCK` on regular files to prevent intermediate symlink escapes and detect mid-scan symlink or inode swaps without recursion or descriptor leaks.
- Hardened `scan()` streaming read loop (`256 KiB` chunks) and expanded pre/post-read `fstat` checks (`st_size`, `st_mtime_ns`, `st_ctime_ns`, `st_mode`, `st_ino`).
- Hardened `validate()` to enforce strict top-level and file-entry key sets, reject boolean `version`/`size`/`mode` confusion, validate `skipped` paths for traversal/duplicates/overlap, and reject NUL bytes.
- Hardened `write_json()` with explicit `os.fchmod(fd, 0o600)`, dangling-symlink pre-checks, UTF-8 encoding, and guaranteed descriptor cleanup; scoped process umask changes inside `main()` with `finally` restoration.
- Structured stderr diagnostics via `logging` (`file_integrity_monitor` logger) without exposing Python tracebacks.

## [1.0.0] - 2026-12-14

### Added
- Initial dependency-free SHA-256 file integrity monitor (`integrity.py`) with `baseline` and `check` commands, atomic exclusive JSON output (`os.link` + `fsync`), symlink skipping, baseline validation, and core unit tests.
