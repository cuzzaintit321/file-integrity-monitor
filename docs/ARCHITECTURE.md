# Architecture

`file-integrity-monitor` is a single-module, standard-library-only Python CLI (`integrity.py`) designed to capture deterministic SHA-256 and POSIX permission baselines for static directory trees and detect unauthorized modifications.

## Component Overview

```mermaid
flowchart TD
    CLI["CLI Parser & Logger (main, build_parser)"] --> Boundary["Path Boundary Check (outside_tree)"]
    Boundary -->|baseline| Scan["Safe dir_fd Scanner (scan)"]
    Boundary -->|check| ReadBase["Safe Baseline Loader (read_baseline)"]
    ReadBase --> Validate["Schema & Path Validator (validate)"]
    Boundary -->|check| Scan
    Scan --> Compare["Drift Engine (compare)"]
    Validate --> Compare
    Scan --> Persist["Atomic 0600 JSON Writer (write_json)"]
    Compare --> Format["Text / JSON Formatter"]
    Compare -->|optional --report| Persist
```

## Module Responsibilities

### 1. CLI & Structured Logging (`build_parser`, `main`, `_configure_logger`)
- Parses `baseline` and `check` subcommands along with `--format`, `--log-level`, `--log-format`, `--verbose`, and `--version`.
- Attaches a temporary stderr handler to the `file_integrity_monitor` logger and cleans it up in `finally` to ensure zero leaked handlers or `ResourceWarning`s during repeated in-process invocations.
- Restores the caller's process `umask` on exit after enforcing `0o077` during execution.
- Maps all operational errors (`OSError`, `ValueError`, `TypeError`, `KeyError`) to clean error messages and exit code `2` without printing tracebacks.

### 2. Boundary & Input Validation (`outside_tree`, `validate`, `read_baseline`)
- **`outside_tree(path, root)`**: Resolves both paths and rejects output destinations inside or equal to the monitored root directory to prevent self-induced drift.
- **`read_baseline(path)`**: Opens the manifest with `O_RDONLY | O_NONBLOCK`, verifies `stat.S_ISREG` before `os.fdopen`, enforces the 128 MiB `MAX_BASELINE_BYTES` cap, decodes UTF-8 strictly, rejects duplicate JSON keys (`object_pairs_hook`) and non-standard JSON constants (`NaN`/`Infinity`), and delegates to `validate()`.
- **`validate(baseline)`**: Verifies schema version `1` (rejecting boolean `True`), `sha256` algorithm, exact allowed key sets, lowercase 64-character hex SHA-256 digests, non-negative integer sizes, POSIX modes (`0o0000..0o7777`), canonical relative POSIX paths (no `..`, leading `/`, `\`, `.` or `\x00`), non-duplicated `skipped` paths, and disjoint `files`/`skipped` sets.

### 3. Safe `dir_fd` Filesystem Scanner (`scan`)
- `_open_root_dir(root)` resolves the user-supplied directory path (`strict=True`) and opens it with `O_RDONLY | os.O_DIRECTORY | O_NOFOLLOW`.
- Uses an explicit iterative DFS ancestor stack (`stack` of `(dir_fd, rel_prefix, iter(subdirs))`) rather than `os.walk` or Python recursion:
  - Bounds simultaneously open file descriptors to tree depth (`O(depth)`), avoiding descriptor exhaustion on wide directory trees and avoiding `RecursionError` on deep trees.
  - Opens every subdirectory via `dir_fd` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and checks `(st_dev, st_ino)` against `lstat`.
  - Records symlinks and non-regular entries (FIFOs, sockets, devices) in `skipped` without opening them.
  - Opens regular files via `dir_fd` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies `S_ISREG` and `(st_dev, st_ino)` match, streams contents in `256 KiB` chunks into `hashlib.sha256()`, and checks pre/post-read `fstat` stability (`st_size`, `st_mtime_ns`, `st_ctime_ns`, `st_mode`, `st_ino`).
  - Closes all open file descriptors in `finally` blocks on every exit path.

### 4. Drift Comparison Engine (`compare`)
- Validates both `baseline` and `current` manifests.
- Computes sorted `added` and `missing` path lists.
- For paths present in both manifests, detects `content` drift (`sha256` or `size` mismatch) and `permissions` drift (`mode` mismatch, including setuid/setgid/sticky bits, reporting `baseline_mode` and `current_mode` in 4-digit octal).
- Preserves both `skipped` and `baseline_skipped` and computes `has_changes` and `incomplete`.

### 5. Atomic Exclusive Persistence (`write_json`)
- Refuses to overwrite existing files or symlinks (including dangling symlinks).
- Writes formatted UTF-8 JSON to a `tempfile.mkstemp` file in the destination directory, applies `os.fchmod(fd, 0o600)`, flushes and calls `os.fsync(fd)`, publishes atomically via `os.link(temporary, destination)`, calls `os.fsync` on the parent directory descriptor, and unlinks the temporary path in `finally`.

## Baseline & Report Schemas

### Baseline Manifest (`version: 1`)
```json
{
  "version": 1,
  "algorithm": "sha256",
  "captured_at": "2026-12-24T00:00:00+00:00",
  "files": {
    "settings.txt": {
      "sha256": "...",
      "size": 9,
      "mode": 420
    }
  },
  "skipped": []
}
```

### Exit Codes
| Code | Meaning |
| --- | --- |
| `0` | Baseline created or check completed cleanly without drift or skipped entries |
| `1` | Drift detected (`added`, `missing`, or `changed` non-empty) |
| `2` | Invalid input, validation/I/O/swap error, or incomplete coverage (`skipped` non-empty without drift) |
| `130` | Interrupted by `SIGINT` (`KeyboardInterrupt`) |
