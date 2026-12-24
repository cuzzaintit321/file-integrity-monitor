# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| 1.1.x | Yes | Current hardened release |
| < 1.1 | No | Upgrade to 1.1.0+ for `dir_fd` traversal and strict manifest validation |

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

- Use GitHub Private Vulnerability Reporting / Security Advisories at:
  `https://github.com/cuzzaintit321/file-integrity-monitor/security/advisories/new`
- Or contact the maintainer via [jasonpauledwards.com](https://jasonpauledwards.com/).

Include reproduction steps, affected version, OS/Python version, and observed impact so the report can be reproduced and patched promptly.

## Security Model and Controls

`file-integrity-monitor` is designed for auditing static local directory trees on Linux under POSIX permissions:

- **Symlink & Traversal Safety**: Directory scanning uses an iterative `dir_fd` traversal (`os.open` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` on subdirectories and `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` on regular files) plus `os.lstat` / `os.fstat` `(st_dev, st_ino)` identity verification. Symlinks and special files (FIFOs, sockets, device nodes) are skipped and recorded in `skipped`, and mid-scan symlink or inode swaps fail safely.
- **Concurrent Read Protection**: Files are streamed in 256 KiB chunks through SHA-256 and checked with pre-read and post-read `os.fstat` comparisons (`st_size`, `st_mtime_ns`, `st_ctime_ns`, `st_mode`, `st_ino`).
- **Manifest Validation**: `validate()` and `read_baseline()` enforce schema version `1`, `sha256` algorithm, lowercase 64-hex digests, non-negative integer file sizes, POSIX mode range `0o0000..0o7777`, canonical relative POSIX paths (rejecting `..`, absolute paths, backslashes, and NUL bytes), duplicate JSON key rejection, non-standard JSON constant rejection (`NaN`/`Infinity`), regular-file checks, UTF-8 decoding, and a 128 MiB manifest size cap.
- **Exclusive `0600` Output Persistence**: `write_json()` creates temporary files via `tempfile.mkstemp`, applies `os.fchmod(..., 0o600)`, flushes and calls `os.fsync`, publishes atomically with `os.link()` (refusing to overwrite existing files or symlinks), and calls `os.fsync()` on the parent directory.
- **Boundary Checks**: `outside_tree()` ensures baseline and report paths resolve outside the monitored root tree.

## Known Operational Limitations

- Baselines are unsigned JSON files. Store trusted baselines off-host or on read-only/integrity-protected media so a compromised host cannot tamper with both monitored files and their reference baseline.
- This tool snapshots static trees; it does not provide kernel/eBPF real-time monitoring, cryptographic baseline signatures, or automatic remediation.
- Baselines and reports disclose relative file paths, file sizes, POSIX modes, and SHA-256 hashes; treat them as sensitive operational artifacts.
