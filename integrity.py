"""Compare a static directory tree to a SHA-256 baseline. Standard library only."""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import logging
import os
import stat
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, NoReturn

__version__ = '1.1.0'

SCHEMA_VERSION = 1
HASH_ALGORITHM = 'sha256'
SHA256_HEX_LENGTH = 64
HEX_CHARS = frozenset('0123456789abcdef')
CHUNK_SIZE = 256 * 1024
MAX_BASELINE_BYTES = 128 * 1024 * 1024
BASELINE_FILE_MODE = 0o600
MAX_POSIX_MODE = 0o7777

EXIT_CLEAN = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2
EXIT_INTERRUPTED = 130

TOP_LEVEL_KEYS = frozenset({'version', 'algorithm', 'captured_at', 'files', 'skipped'})
FILE_ENTRY_KEYS = frozenset({'sha256', 'size', 'mode'})
LOGGER_NAME = 'file_integrity_monitor'


def utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format with second precision."""
    return datetime.now(UTC).isoformat(timespec='seconds')


class _JsonLogFormatter(logging.Formatter):
    """Format log records as single-line JSON objects for structured log ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec='seconds')
        payload: dict[str, Any] = {
            'timestamp': timestamp,
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
        }
        event = getattr(record, 'event', None)
        if isinstance(event, str) and event:
            payload['event'] = event
        details = getattr(record, 'details', None)
        if isinstance(details, dict):
            payload['details'] = details
        return json.dumps(payload, separators=(',', ':'))


def _configure_logger(level_name: str, log_format: str) -> tuple[logging.Logger, logging.Handler]:
    """Attach a stderr handler to the module logger and return both for lifecycle cleanup."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level_name.upper(), logging.WARNING))
    logger.propagate = False
    handler = logging.StreamHandler(sys.stderr)
    if log_format == 'json':
        handler.setFormatter(_JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
    logger.addHandler(handler)
    return logger, handler


def _require_non_empty_path(path: str | os.PathLike[str], label: str) -> Path:
    raw = os.fspath(path)
    if not raw or '\x00' in raw:
        raise ValueError(f'{label} must be a non-empty valid path')
    return Path(raw)


def _validate_relative_path(name: object) -> str:
    """Validate that a baseline path is a canonical, non-traversing relative POSIX path."""
    if not isinstance(name, str) or not name or '\x00' in name or '\\' in name:
        raise ValueError('Unsafe baseline filename')
    pure = PurePosixPath(name)
    if pure.is_absolute() or '..' in pure.parts or str(pure) != name or name == '.':
        raise ValueError('Unsafe baseline filename')
    return name


def _resolve_path(raw: Path, *, strict: bool = False) -> Path:
    """Resolve a path while converting circular symlink errors uniformly to ValueError."""
    try:
        return raw.resolve(strict=strict)
    except RuntimeError as error:
        if 'Symlink loop' in str(error):
            raise ValueError('Path contains a circular symlink') from error
        raise
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError('Path contains a circular symlink') from error
        raise


def _open_root_dir(root: str | os.PathLike[str]) -> tuple[Path, int]:
    """Resolve and safely open the target root directory without following a swapped symlink."""
    raw = _require_non_empty_path(root, 'Target directory')
    try:
        resolved = _resolve_path(raw, strict=True)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            raise ValueError('Target must be a directory') from error
        raise
    if not resolved.is_dir():
        raise ValueError('Target must be a directory')
    try:
        root_fd = os.open(resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError('Symlink swap detected on target directory') from error
        if error.errno in (errno.ENOTDIR, errno.ENOENT):
            raise ValueError('Target must be a directory') from error
        if error.errno in (errno.EACCES, errno.EPERM):
            raise PermissionError(
                error.errno, f'Permission denied opening root: {resolved}'
            ) from error
        raise
    return resolved, root_fd


def _open_regular_file(dir_fd: int, name: str, relative: str) -> int:
    """Open a regular file relative to dir_fd without following symlinks."""
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f'Symlink swap detected while opening: {relative}') from error
        if error.errno == errno.ENOENT:
            raise FileNotFoundError(
                error.errno, f'File vanished while scanning: {relative}', relative
            ) from error
        if error.errno in (errno.EACCES, errno.EPERM):
            raise PermissionError(
                error.errno, f'Permission denied reading: {relative}', relative
            ) from error
        raise


def _hash_regular_file(
    file_fd: int, relative: str, entry_stat: os.stat_result
) -> dict[str, Any]:
    """Stream a regular file through SHA-256 and verify inode/metadata stability."""
    try:
        stream = os.fdopen(file_fd, 'rb')
    except Exception:
        with contextlib.suppress(OSError):
            os.close(file_fd)
        raise
    with stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f'Non-regular file swap detected while opening: {relative}')
        if (before.st_dev, before.st_ino) != (entry_stat.st_dev, entry_stat.st_ino):
            raise ValueError(f'File replaced while opening: {relative}')
        checksum = hashlib.sha256()
        while chunk := stream.read(CHUNK_SIZE):
            checksum.update(chunk)
        after = os.fstat(stream.fileno())
        if (
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
            before.st_mode,
            before.st_ino,
        ) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
            after.st_mode,
            after.st_ino,
        ):
            raise ValueError(f'File changed while reading: {relative}')
        return {
            'sha256': checksum.hexdigest(),
            'size': before.st_size,
            'mode': stat.S_IMODE(before.st_mode),
        }


def _open_subdir(
    parent_fd: int, name: str, relative: str, expected_stat: os.stat_result
) -> int:
    """Open a subdirectory via dir_fd without following symlinks and verify identity."""
    try:
        sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f'Symlink swap detected on directory: {relative}') from error
        if error.errno == errno.ENOTDIR:
            raise ValueError(f'Directory replaced while traversing: {relative}') from error
        if error.errno == errno.ENOENT:
            raise FileNotFoundError(
                error.errno, f'Directory vanished while scanning: {relative}', relative
            ) from error
        if error.errno in (errno.EACCES, errno.EPERM):
            raise PermissionError(
                error.errno, f'Permission denied traversing: {relative}', relative
            ) from error
        raise
    try:
        actual_stat = os.fstat(sub_fd)
        if not stat.S_ISDIR(actual_stat.st_mode):
            raise ValueError(f'Directory replaced while traversing: {relative}')
        if (actual_stat.st_dev, actual_stat.st_ino) != (
            expected_stat.st_dev,
            expected_stat.st_ino,
        ):
            raise ValueError(f'Directory replaced while traversing: {relative}')
    except Exception:
        with contextlib.suppress(OSError):
            os.close(sub_fd)
        raise
    return sub_fd


def _scan_directory_entries(
    dir_fd: int,
    rel_prefix: str,
    files: dict[str, dict[str, Any]],
    skipped: list[str],
) -> list[tuple[str, str, os.stat_result]]:
    """Scan all entries in an open directory descriptor, returning subdirectories to traverse."""
    subdirs: list[tuple[str, str, os.stat_result]] = []
    for name in sorted(os.listdir(dir_fd)):
        relative = f'{rel_prefix}/{name}' if rel_prefix else name
        try:
            entry_stat = os.lstat(name, dir_fd=dir_fd)
        except OSError as error:
            if error.errno == errno.ENOENT:
                raise FileNotFoundError(
                    error.errno, f'Entry vanished while scanning: {relative}', relative
                ) from error
            if error.errno in (errno.EACCES, errno.EPERM):
                raise PermissionError(
                    error.errno, f'Permission denied stating: {relative}', relative
                ) from error
            raise
        if stat.S_ISLNK(entry_stat.st_mode):
            skipped.append(relative)
            continue
        if stat.S_ISDIR(entry_stat.st_mode):
            subdirs.append((name, relative, entry_stat))
            continue
        if not stat.S_ISREG(entry_stat.st_mode):
            skipped.append(relative)
            continue
        file_fd = _open_regular_file(dir_fd, name, relative)
        files[relative] = _hash_regular_file(file_fd, relative, entry_stat)
    return subdirs


def scan(root: str | os.PathLike[str]) -> dict[str, Any]:
    """Scan a directory tree via dir_fd traversal, hashing regular files and skipping symlinks."""
    _, root_fd = _open_root_dir(root)
    files: dict[str, dict[str, Any]] = {}
    skipped: list[str] = []
    stack: list[tuple[int, str, Iterator[tuple[str, str, os.stat_result]]]] = []
    try:
        root_subdirs = _scan_directory_entries(root_fd, '', files, skipped)
        stack.append((root_fd, '', iter(root_subdirs)))
        root_fd = -1
        while stack:
            parent_fd, _, subdir_iter = stack[-1]
            try:
                sub_name, sub_relative, sub_stat = next(subdir_iter)
            except StopIteration:
                stack.pop()
                os.close(parent_fd)
                continue
            sub_fd = _open_subdir(parent_fd, sub_name, sub_relative, sub_stat)
            try:
                child_subdirs = _scan_directory_entries(sub_fd, sub_relative, files, skipped)
            except Exception:
                with contextlib.suppress(OSError):
                    os.close(sub_fd)
                raise
            stack.append((sub_fd, sub_relative, iter(child_subdirs)))
    finally:
        if root_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(root_fd)
        while stack:
            fd, _, _ = stack.pop()
            with contextlib.suppress(OSError):
                os.close(fd)
    return {
        'version': SCHEMA_VERSION,
        'algorithm': HASH_ALGORITHM,
        'captured_at': utc_now(),
        'files': files,
        'skipped': sorted(skipped),
    }


def _validate_file_entry(item: object) -> None:
    """Validate a single file metadata record inside a baseline manifest."""
    if not isinstance(item, dict) or not FILE_ENTRY_KEYS.issubset(item.keys()):
        raise ValueError('Invalid baseline entry')
    unknown = set(item.keys()) - FILE_ENTRY_KEYS
    if unknown:
        raise ValueError('Unsupported fields in baseline entry')
    sha256 = item.get('sha256')
    if (
        not isinstance(sha256, str)
        or len(sha256) != SHA256_HEX_LENGTH
        or any(char not in HEX_CHARS for char in sha256)
    ):
        raise ValueError('Invalid baseline checksum')
    size = item.get('size')
    mode = item.get('mode')
    if (
        type(size) is not int
        or size < 0
        or type(mode) is not int
        or not 0 <= mode <= MAX_POSIX_MODE
    ):
        raise ValueError('Invalid baseline metadata')


def validate(baseline: Any) -> dict[str, Any]:
    """Validate baseline schema, types, checksums, POSIX modes, and path safety."""
    if not isinstance(baseline, dict):
        raise ValueError('Unsupported baseline format')
    unknown_top = set(baseline.keys()) - TOP_LEVEL_KEYS
    if unknown_top:
        raise ValueError('Unsupported baseline format')
    if (
        type(baseline.get('version')) is not int
        or baseline.get('version') != SCHEMA_VERSION
        or baseline.get('algorithm') != HASH_ALGORITHM
        or not isinstance(baseline.get('files'), dict)
    ):
        raise ValueError('Unsupported baseline format')
    if 'captured_at' in baseline and (
        not isinstance(baseline['captured_at'], str) or not baseline['captured_at'].strip()
    ):
        raise ValueError('Invalid baseline timestamp')
    for name, item in baseline['files'].items():
        _validate_relative_path(name)
        _validate_file_entry(item)
    skipped = baseline.get('skipped')
    if not isinstance(skipped, list):
        raise ValueError('Invalid skipped-entry list')
    seen_skipped: set[str] = set()
    for entry in skipped:
        _validate_relative_path(entry)
        if entry in seen_skipped:
            raise ValueError('Duplicate entry in skipped list')
        seen_skipped.add(entry)
    if seen_skipped & baseline['files'].keys():
        raise ValueError('Baseline entry cannot appear in both files and skipped')
    return baseline


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject JSON objects containing duplicate keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key in baseline: {key}')
        result[key] = value
    return result


def _reject_json_constant(value: str) -> NoReturn:
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise ValueError(f'Invalid JSON constant in baseline: {value}')


def read_baseline(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Safely read, bound-check, parse, and validate a baseline JSON file."""
    baseline_path = _require_non_empty_path(path, 'Baseline path')
    try:
        fd = os.open(baseline_path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as error:
        if error.errno == errno.ENOENT:
            raise FileNotFoundError(
                error.errno, f'Baseline file not found: {baseline_path}', str(baseline_path)
            ) from error
        if error.errno in (errno.EACCES, errno.EPERM):
            raise PermissionError(
                error.errno,
                f'Permission denied reading baseline: {baseline_path}',
                str(baseline_path),
            ) from error
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Baseline path must be a regular file')
        if info.st_size > MAX_BASELINE_BYTES:
            raise ValueError(
                f'Baseline exceeds maximum supported size ({MAX_BASELINE_BYTES} bytes)'
            )
        stream = os.fdopen(fd, 'rb')
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    with stream:
        raw_bytes = stream.read(MAX_BASELINE_BYTES + 1)
    if len(raw_bytes) > MAX_BASELINE_BYTES:
        raise ValueError(f'Baseline exceeds maximum supported size ({MAX_BASELINE_BYTES} bytes)')
    try:
        text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('Baseline file is not valid UTF-8') from error
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as error:
        raise ValueError(f'Invalid baseline JSON: {error.msg}') from error
    return validate(parsed)


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare a validated baseline manifest against a current directory scan."""
    validate(baseline)
    validate(current)
    old, new = baseline['files'], current['files']
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for name in sorted(old.keys() & new.keys()):
        reasons: list[str] = []
        if old[name]['sha256'] != new[name]['sha256'] or old[name]['size'] != new[name]['size']:
            reasons.append('content')
        if old[name]['mode'] != new[name]['mode']:
            reasons.append('permissions')
        if reasons:
            entry: dict[str, Any] = {'path': name, 'reasons': reasons}
            if 'permissions' in reasons:
                entry['baseline_mode'] = f"{old[name]['mode']:04o}"
                entry['current_mode'] = f"{new[name]['mode']:04o}"
            changed.append(entry)
        else:
            unchanged += 1
    result: dict[str, Any] = {
        'checked_at': utc_now(),
        'added': sorted(new.keys() - old.keys()),
        'missing': sorted(old.keys() - new.keys()),
        'changed': changed,
        'unchanged_count': unchanged,
        'skipped': list(current['skipped']),
        'baseline_skipped': list(baseline['skipped']),
    }
    result['has_changes'] = bool(result['added'] or result['missing'] or result['changed'])
    result['incomplete'] = bool(result['skipped'] or result['baseline_skipped'])
    return result


def outside_tree(path: str | os.PathLike[str], root: str | os.PathLike[str]) -> None:
    """Ensure baseline and report output paths reside outside the monitored directory tree."""
    destination = _resolve_path(_require_non_empty_path(path, 'Output path'))
    source = _resolve_path(_require_non_empty_path(root, 'Target directory'))
    if destination == source or source in destination.parents:
        raise ValueError('Baseline and report files must be outside the monitored tree')


def write_json(path: str | os.PathLike[str], payload: dict[str, Any]) -> None:
    """Atomically write JSON with mode 0600 without overwriting any existing file or symlink."""
    destination = _require_non_empty_path(path, 'Output path')
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(errno.EEXIST, 'Destination already exists', str(destination))
    descriptor, temporary = tempfile.mkstemp(
        dir=destination.parent, prefix='.tmp-', suffix='.json'
    )
    try:
        os.fchmod(descriptor, BASELINE_FILE_MODE)
        try:
            stream = os.fdopen(descriptor, 'w', encoding='utf-8')
        except Exception:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            raise
        with stream:
            json.dump(payload, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, destination)
        directory_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


def format_baseline_output(
    baseline: dict[str, Any], baseline_file: str, output_format: str
) -> str:
    """Format baseline creation output as human-readable text or JSON."""
    if output_format == 'json':
        return json.dumps(
            {
                'status': 'saved',
                'baseline_file': baseline_file,
                'captured_at': baseline['captured_at'],
                'files_count': len(baseline['files']),
                'skipped_count': len(baseline['skipped']),
                'skipped': baseline['skipped'],
            },
            indent=2,
        )
    lines = [
        f"Baseline saved: {len(baseline['files'])} files, {len(baseline['skipped'])} skipped"
    ]
    if baseline['skipped']:
        lines.append('Skipped entries: ' + ', '.join(baseline['skipped']))
    return '\n'.join(lines)


def format_check_text(result: dict[str, Any]) -> str:
    """Format an integrity comparison report as human-readable text."""
    if result['has_changes']:
        status = 'DRIFT DETECTED'
    elif result['incomplete']:
        status = 'INCOMPLETE COVERAGE'
    else:
        status = 'CLEAN'
    lines = [
        f'Status: {status}',
        f"Checked at: {result['checked_at']}",
        f"Unchanged: {result['unchanged_count']}",
        f"Added ({len(result['added'])}):",
        *(f'  + {item}' for item in result['added']),
        f"Missing ({len(result['missing'])}):",
        *(f'  - {item}' for item in result['missing']),
        f"Changed ({len(result['changed'])}):",
    ]
    for item in result['changed']:
        reasons = list(item['reasons'])
        if 'permissions' in reasons and 'baseline_mode' in item and 'current_mode' in item:
            idx = reasons.index('permissions')
            reasons[idx] = f"permissions ({item['baseline_mode']} -> {item['current_mode']})"
        lines.append(f"  * {item['path']} [{', '.join(reasons)}]")
    lines.append(
        f"Skipped: {len(result['skipped'])} current, {len(result['baseline_skipped'])} baseline"
    )
    if result['skipped']:
        lines.append('Current skipped: ' + ', '.join(result['skipped']))
    if result['baseline_skipped']:
        lines.append('Baseline skipped: ' + ', '.join(result['baseline_skipped']))
    return '\n'.join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    shared_logging = argparse.ArgumentParser(add_help=False)
    shared_logging.add_argument(
        '--log-level',
        choices=('DEBUG', 'INFO', 'WARNING', 'ERROR'),
        default=argparse.SUPPRESS,
        help='Set diagnostic stderr log verbosity (default: WARNING).',
    )
    shared_logging.add_argument(
        '--log-format',
        choices=('text', 'json'),
        default=argparse.SUPPRESS,
        help='Format diagnostic stderr logs as text or JSON (default: text).',
    )
    shared_logging.add_argument(
        '-v',
        '--verbose',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Shortcut for --log-level INFO.',
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument(
        '--log-level',
        choices=('DEBUG', 'INFO', 'WARNING', 'ERROR'),
        default='WARNING',
        help='Set diagnostic stderr log verbosity (default: WARNING).',
    )
    parser.add_argument(
        '--log-format',
        choices=('text', 'json'),
        default='text',
        help='Format diagnostic stderr logs as text or JSON (default: text).',
    )
    parser.add_argument(
        '-v',
        '--verbose',
        action='store_true',
        help='Shortcut for --log-level INFO.',
    )

    sub = parser.add_subparsers(dest='action', required=True)
    baseline_cmd = sub.add_parser(
        'baseline',
        parents=[shared_logging],
        help='Capture a SHA-256 and permission baseline for a directory tree.',
    )
    baseline_cmd.add_argument('directory', help='Target directory tree to snapshot.')
    baseline_cmd.add_argument('baseline_file', help='Destination JSON baseline file path.')
    baseline_cmd.add_argument(
        '--format',
        choices=('text', 'json'),
        default='text',
        help='Standard output format (default: text).',
    )

    check_cmd = sub.add_parser(
        'check',
        parents=[shared_logging],
        help='Compare a directory tree against a previously saved baseline.',
    )
    check_cmd.add_argument('directory', help='Target directory tree to verify.')
    check_cmd.add_argument('baseline_file', help='Existing JSON baseline file path.')
    check_cmd.add_argument('--report', help='Optional path to write the JSON report exclusively.')
    check_cmd.add_argument(
        '--format',
        choices=('json', 'text'),
        default='json',
        help='Standard output format (default: json).',
    )
    return parser


def _run_baseline(args: argparse.Namespace, logger: logging.Logger) -> int:
    started = time.monotonic()
    logger.info(
        'Starting baseline scan for %s',
        args.directory,
        extra={'event': 'baseline_started', 'details': {'directory': args.directory}},
    )
    baseline = scan(args.directory)
    write_json(args.baseline_file, baseline)
    elapsed_ms = round((time.monotonic() - started) * 1000, 2)
    if baseline['skipped']:
        logger.warning(
            'Baseline saved with %d skipped entries',
            len(baseline['skipped']),
            extra={
                'event': 'incomplete_coverage',
                'details': {'skipped_count': len(baseline['skipped'])},
            },
        )
    logger.info(
        'Baseline saved in %.2f ms (%d files, %d skipped)',
        elapsed_ms,
        len(baseline['files']),
        len(baseline['skipped']),
        extra={
            'event': 'baseline_saved',
            'details': {
                'files_count': len(baseline['files']),
                'skipped_count': len(baseline['skipped']),
                'duration_ms': elapsed_ms,
            },
        },
    )
    print(format_baseline_output(baseline, args.baseline_file, args.format))
    return EXIT_ERROR if baseline['skipped'] else EXIT_CLEAN


def _run_check(args: argparse.Namespace, logger: logging.Logger) -> int:
    started = time.monotonic()
    if args.report:
        outside_tree(args.report, args.directory)
        if _resolve_path(Path(args.baseline_file)) == _resolve_path(Path(args.report)):
            raise ValueError('Report path must differ from baseline file')
    logger.info(
        'Starting integrity check for %s',
        args.directory,
        extra={'event': 'check_started', 'details': {'directory': args.directory}},
    )
    baseline = read_baseline(args.baseline_file)
    result = compare(baseline, scan(args.directory))
    if args.report:
        write_json(args.report, result)
    elapsed_ms = round((time.monotonic() - started) * 1000, 2)
    logger.info(
        'Integrity check finished in %.2f ms (has_changes=%s, incomplete=%s)',
        elapsed_ms,
        result['has_changes'],
        result['incomplete'],
        extra={
            'event': 'check_completed',
            'details': {
                'has_changes': result['has_changes'],
                'incomplete': result['incomplete'],
                'unchanged_count': result['unchanged_count'],
                'added_count': len(result['added']),
                'missing_count': len(result['missing']),
                'changed_count': len(result['changed']),
                'duration_ms': elapsed_ms,
            },
        },
    )
    if args.format == 'text':
        print(format_check_text(result))
    else:
        print(json.dumps(result, indent=2))
    if result['has_changes']:
        return EXIT_DRIFT
    return EXIT_ERROR if result['incomplete'] else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for baseline creation and integrity verification."""
    parser = build_parser()
    args = parser.parse_args(argv)
    effective_level = 'INFO' if args.verbose else args.log_level
    logger, handler = _configure_logger(effective_level, args.log_format)
    previous_umask = os.umask(0o077)
    try:
        outside_tree(args.baseline_file, args.directory)
        if args.action == 'baseline':
            return _run_baseline(args, logger)
        return _run_check(args, logger)
    except KeyboardInterrupt:
        logger.error(
            'Integrity check interrupted by user',
            extra={'event': 'interrupted'},
        )
        return EXIT_INTERRUPTED
    except (OSError, ValueError, TypeError, KeyError) as error:
        logger.error(
            'Integrity check failed: %s',
            error,
            extra={'event': 'check_failed', 'details': {'error_type': type(error).__name__}},
        )
        return EXIT_ERROR
    finally:
        os.umask(previous_umask)
        logger.removeHandler(handler)
        handler.close()


if __name__ == '__main__':
    raise SystemExit(main())
