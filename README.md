# File Integrity Monitor

[![CI](https://github.com/cuzzaintit321/file-integrity-monitor/actions/workflows/checks.yml/badge.svg)](https://github.com/cuzzaintit321/file-integrity-monitor/actions/workflows/checks.yml)

![file-integrity-monitor project banner](docs/project-banner.webp)

A dependency-free **Python** CLI that snapshots SHA-256 checksums and POSIX file permissions (`0o0000`–`0o7777`), detects content, permission, added, and missing file drift, and writes exclusive `0600` JSON baselines and reports.

## Installation & Requirements

- **OS**: Linux (POSIX `dir_fd` / `O_NOFOLLOW` traversal)
- **Python**: 3.11+ (uses Python standard library only; zero third-party runtime dependencies)

Run directly from a clone:

```bash
git clone https://github.com/cuzzaintit321/file-integrity-monitor.git
cd file-integrity-monitor
python3 integrity.py --help
```

Or install into a virtual environment via `pyproject.toml`:

```bash
pip install .
file-integrity-monitor --help
```

## Quickstart & Usage

```bash
mkdir -p demo/source baselines reports
printf 'original\n' > demo/source/settings.txt

# 1. Capture a baseline outside the monitored directory
python3 integrity.py baseline demo/source baselines/demo.baseline.json

# 2. Verify against the baseline (exits 0 when clean)
python3 integrity.py check demo/source baselines/demo.baseline.json

# 3. Modify content or permissions and re-check (exits 1 on drift)
printf 'changed\n' > demo/source/settings.txt
chmod 0750 demo/source/settings.txt
python3 integrity.py check demo/source baselines/demo.baseline.json --report reports/drift.report.json
```

Baseline and report files must always reside **outside** the monitored directory to prevent self-generated drift.

### CLI Options

| Command / Flag | Description |
| --- | --- |
| `baseline <dir> <baseline_file>` | Snapshot `<dir>` into `<baseline_file>` |
| `check <dir> <baseline_file>` | Compare `<dir>` against `<baseline_file>` |
| `--report <report_file>` | (`check`) Write complete JSON drift report exclusively (`0600`) |
| `--format {text,json}` | Output format (`baseline` defaults to `text`; `check` defaults to `json`) |
| `--log-level {DEBUG,INFO,WARNING,ERROR}` | Diagnostic `stderr` log verbosity (default: `WARNING`) |
| `--log-format {text,json}` | Diagnostic `stderr` log format (`text` or structured single-line `json`) |
| `-v`, `--verbose` | Shortcut for `--log-level INFO` |
| `--version` | Print version and exit |

Example human-readable output with structured JSON stderr diagnostics:

```bash
python3 integrity.py check demo/source baselines/demo.baseline.json --format text --log-format json --log-level INFO
```

Existing baseline and report files are **never overwritten**. Choose a new filename when regenerating baselines or saving additional reports.

## Behavior & Exit Codes

- Streams each regular file in `256 KiB` chunks through SHA-256 and records byte size and full POSIX mode bits (`stat.S_IMODE`, including setuid/setgid/sticky bits).
- Traverses directories via `dir_fd` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`) and opens files with `O_NOFOLLOW | O_NONBLOCK`, verifying `(st_dev, st_ino)` identity and pre/post-read `fstat` stability.
- Reports symlinks and special entries (FIFOs, sockets, device nodes) in `skipped` without following them outside the monitored tree.
- Fails cleanly on unreadable directories/files, vanished entries, mid-read file modifications, or symlink/inode swaps.
- Keeps baselines portable with canonical relative POSIX paths.

| Exit | Meaning |
| --- | --- |
| `0` | Baseline saved or check completed without drift or skipped entries |
| `1` | Drift detected (`added`, `missing`, or `changed` files reported) |
| `2` | Invalid input/baseline, access/write/swap error, or incomplete coverage (`skipped` non-empty without drift) |
| `130` | Interrupted by `SIGINT` |

When skipped entries exist during `baseline`, the baseline is still written (`0600`) and the command exits `2` to flag incomplete coverage. A previously tracked file replaced by a symlink is reported as both `missing` and `skipped`, exiting `1`. Empty directories, file ownership, timestamps, ACLs, extended attributes, hardlink relationships, and symlink targets are not tracked.

## Baseline & Report Security

- **Schema & Path Validation**: Rejects non-regular baseline inputs, oversized manifests (> 128 MiB), invalid UTF-8, duplicate JSON keys, non-standard JSON constants (`NaN`/`Infinity`), unsupported schema versions/algorithms, invalid SHA-256 digests, out-of-range sizes/modes, and unsafe paths (`..`, leading `/`, `\`, NUL bytes, or duplicate/overlapping `skipped` entries).
- **Exclusive `0600` Writes**: Uses `tempfile.mkstemp` + `os.fchmod(..., 0o600)` + `os.fsync` + `os.link` + directory `fsync` so existing files and symlinks are never overwritten.
- **Custody & Backup**: Baselines are unsigned JSON files. Store authoritative baselines offline, on read-only media, or in access-controlled storage separate from the monitored host, and rotate/archive baselines deliberately after verified maintenance. See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting instructions.

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component diagram, `dir_fd` scanner lifecycle, JSON schema, and module design.

## Limits & Safe Interpretation

Use static trees under your own control. This is not a filesystem snapshot or kernel real-time watcher; edits across multiple files are not captured transactionally. Concurrent file reads are verified via `fstat`, and symlink swaps fail safely, but the tool is not designed for rapidly mutating databases or adversarial multi-tenant filesystems.

A changed checksum indicates changed bytes, **not proof of malware**. Baselines and reports reveal relative paths, sizes, permissions, and hashes; store them in ignored `baselines/` and `reports/` directories and never commit operational baselines.

## Testing & Verification

Run the test suite and static security/lint checks:

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -v
ruff check .
bandit -r integrity.py
bash -n publish.sh
python3 -m compileall -q .
```

The test suite in [tests/test_integrity.py](tests/test_integrity.py) exercises unchanged trees, content/permission/setuid drift, added/missing files, symlink skipping and symlink-swap detection, FIFO handling, streaming chunked SHA-256 verification, unreadable/vanished entries, output boundary checks, exclusive `0600` writes, tampered/malformed manifest rejection, and CLI exit codes/formats/structured logging. CI validates every push and pull request across Python 3.11, 3.12, and 3.13 via [`.github/workflows/checks.yml`](.github/workflows/checks.yml).

## Contributing & Changelog

- Contribution guidelines and local setup: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## Publish

With GitHub CLI signed in, `bash publish.sh` creates public repository `cuzzaintit321/file-integrity-monitor`, adds its description, commits files, and pushes. It stops if a local checkout or repository already exists; inspect partial results before retrying.

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
