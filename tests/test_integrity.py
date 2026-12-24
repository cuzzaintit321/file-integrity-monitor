import contextlib
import errno
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import integrity


class IntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'a.txt').write_text('original', encoding='utf-8')

    def test_unchanged_tree(self) -> None:
        nested = self.source / 'sub'
        nested.mkdir()
        (nested / 'b.txt').write_text('nested', encoding='utf-8')
        baseline = integrity.scan(self.source)
        result = integrity.compare(baseline, integrity.scan(self.source))
        self.assertFalse(result['has_changes'])
        self.assertFalse(result['incomplete'])
        self.assertEqual(result['unchanged_count'], 2)

    def test_content_permissions_added_and_missing(self) -> None:
        (self.source / 'removed').write_text('old', encoding='utf-8')
        (self.source / 'a.txt').chmod(0o644)
        baseline = integrity.scan(self.source)
        (self.source / 'a.txt').write_text('modified', encoding='utf-8')
        (self.source / 'a.txt').chmod(0o700)
        (self.source / 'removed').unlink()
        (self.source / 'new').write_bytes(b'new')
        result = integrity.compare(baseline, integrity.scan(self.source))
        self.assertTrue(result['has_changes'])
        self.assertEqual(result['added'], ['new'])
        self.assertEqual(result['missing'], ['removed'])
        self.assertEqual(result['changed'][0]['path'], 'a.txt')
        self.assertEqual(result['changed'][0]['reasons'], ['content', 'permissions'])
        self.assertEqual(result['changed'][0]['baseline_mode'], '0644')
        self.assertEqual(result['changed'][0]['current_mode'], '0700')

    def test_special_permission_bits_drift(self) -> None:
        target = self.source / 'exec.sh'
        target.write_text('#!/bin/sh\n', encoding='utf-8')
        target.chmod(0o755)
        baseline = integrity.scan(self.source)
        target.chmod(0o4755)
        result = integrity.compare(baseline, integrity.scan(self.source))
        self.assertTrue(result['has_changes'])
        self.assertEqual(result['changed'][0]['reasons'], ['permissions'])
        self.assertEqual(result['changed'][0]['baseline_mode'], '0755')
        self.assertEqual(result['changed'][0]['current_mode'], '4755')

    def test_symlinks_skipped_and_coverage_marked_incomplete(self) -> None:
        outside_dir = self.root / 'outside_dir'
        outside_dir.mkdir()
        (outside_dir / 'secret.txt').write_text('secret', encoding='utf-8')
        (self.source / 'link').symlink_to('/etc/passwd')
        (self.source / 'dir_link').symlink_to(outside_dir)
        baseline = integrity.scan(self.source)
        self.assertNotIn('link', baseline['files'])
        self.assertNotIn('dir_link', baseline['files'])
        self.assertNotIn('dir_link/secret.txt', baseline['files'])
        self.assertEqual(baseline['skipped'], ['dir_link', 'link'])
        self.assertTrue(integrity.compare(baseline, baseline)['incomplete'])

    def test_tracked_file_replaced_by_symlink_reports_drift(self) -> None:
        baseline = integrity.scan(self.source)
        (self.source / 'a.txt').unlink()
        (self.source / 'a.txt').symlink_to('/etc/passwd')
        result = integrity.compare(baseline, integrity.scan(self.source))
        self.assertTrue(result['has_changes'])
        self.assertTrue(result['incomplete'])
        self.assertEqual(result['missing'], ['a.txt'])
        self.assertEqual(result['skipped'], ['a.txt'])

    def test_fifo_skipped_without_blocking(self) -> None:
        os.mkfifo(self.source / 'pipe')
        baseline = integrity.scan(self.source)
        self.assertEqual(baseline['skipped'], ['pipe'])
        self.assertEqual(list(baseline['files'].keys()), ['a.txt'])

    def test_symlink_swap_detected_on_file_and_directory(self) -> None:
        sub = self.source / 'sub'
        sub.mkdir()
        (sub / 'nested.txt').write_text('nested', encoding='utf-8')
        real_open = os.open

        def file_eloop(path, flags, *args, **kwargs):
            if path == 'a.txt' and (flags & os.O_NOFOLLOW):
                raise OSError(errno.ELOOP, 'Too many levels of symbolic links')
            return real_open(path, flags, *args, **kwargs)

        with (
            mock.patch('integrity.os.open', side_effect=file_eloop),
            self.assertRaisesRegex(ValueError, 'Symlink swap detected'),
        ):
            integrity.scan(self.source)

        def dir_eloop(path, flags, *args, **kwargs):
            if path == 'sub' and (flags & os.O_DIRECTORY):
                raise OSError(errno.ELOOP, 'Too many levels of symbolic links')
            return real_open(path, flags, *args, **kwargs)

        with (
            mock.patch('integrity.os.open', side_effect=dir_eloop),
            self.assertRaisesRegex(ValueError, 'Symlink swap detected'),
        ):
            integrity.scan(self.source)

    def test_mid_read_modification_and_inode_swap_detected(self) -> None:
        real_fstat = os.fstat
        calls = {'count': 0}

        def mutated_after_fstat(fd):
            st = real_fstat(fd)
            calls['count'] += 1
            if calls['count'] == 2:
                fake = list(st)
                fake[stat.ST_SIZE] = st.st_size + 5
                return os.stat_result(fake)
            return st

        with (
            mock.patch('integrity.os.fstat', side_effect=mutated_after_fstat),
            self.assertRaisesRegex(ValueError, 'File changed while reading'),
        ):
            integrity.scan(self.source)

    def test_unreadable_file_and_directory_fail(self) -> None:
        if os.geteuid() == 0:
            self.skipTest('Root bypasses POSIX mode 0000 read checks')
        secret = self.source / 'secret.txt'
        secret.write_text('locked', encoding='utf-8')
        secret.chmod(0o000)
        self.addCleanup(secret.chmod, 0o600)
        with self.assertRaises(PermissionError):
            integrity.scan(self.source)
        secret.chmod(0o600)

        locked_dir = self.source / 'locked_dir'
        locked_dir.mkdir()
        locked_dir.chmod(0o000)
        self.addCleanup(locked_dir.chmod, 0o700)
        with self.assertRaises(PermissionError):
            integrity.scan(self.source)

    def test_vanished_file_fails_cleanly(self) -> None:
        real_open = os.open

        def vanished_open(path, flags, *args, **kwargs):
            if path == 'a.txt':
                raise OSError(errno.ENOENT, 'No such file or directory')
            return real_open(path, flags, *args, **kwargs)

        with (
            mock.patch('integrity.os.open', side_effect=vanished_open),
            self.assertRaises(FileNotFoundError),
        ):
            integrity.scan(self.source)

    def test_streaming_sha256_large_file(self) -> None:
        payload = os.urandom(integrity.CHUNK_SIZE * 3 + 321)
        large = self.source / 'large.bin'
        large.write_bytes(payload)
        expected_hash = hashlib.sha256(payload).hexdigest()

        read_sizes: list[int] = []
        real_fdopen = os.fdopen

        def spying_fdopen(fd, mode='r', *args, **kwargs):
            stream = real_fdopen(fd, mode, *args, **kwargs)
            if 'b' in mode:
                orig_read = stream.read

                def wrapped_read(size=-1):
                    read_sizes.append(size)
                    return orig_read(size)

                stream.read = wrapped_read  # type: ignore[method-assign]
            return stream

        with mock.patch('integrity.os.fdopen', side_effect=spying_fdopen):
            baseline = integrity.scan(self.source)

        self.assertEqual(baseline['files']['large.bin']['sha256'], expected_hash)
        self.assertEqual(baseline['files']['large.bin']['size'], len(payload))
        self.assertGreaterEqual(len(read_sizes), 4)
        self.assertTrue(all(size == integrity.CHUNK_SIZE for size in read_sizes))

    def test_baseline_and_report_outside_source(self) -> None:
        for bad_path in (
            self.source,
            self.source / 'baseline.json',
            self.root / 'other' / '..' / 'source' / 'report.json',
        ):
            with self.subTest(bad_path=bad_path), self.assertRaises(ValueError):
                integrity.outside_tree(bad_path, self.source)

        symlink_in_outside = self.root / 'escape.json'
        symlink_in_outside.symlink_to(self.source / 'inside.json')
        with self.assertRaises(ValueError):
            integrity.outside_tree(symlink_in_outside, self.source)

    def test_exclusive_output_keeps_existing_baseline_and_enforces_0600(self) -> None:
        path = self.root / 'baseline.json'
        previous_umask = os.umask(0o000)
        try:
            integrity.write_json(path, {'sentinel': True})
        finally:
            os.umask(previous_umask)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            integrity.write_json(path, {})
        self.assertTrue(json.loads(path.read_text(encoding='utf-8'))['sentinel'])

        dangling = self.root / 'dangling.json'
        dangling.symlink_to(self.root / 'nonexistent.json')
        with self.assertRaises(FileExistsError):
            integrity.write_json(dangling, {'sentinel': False})

    def test_validate_rejects_traversal_and_tampered_manifests(self) -> None:
        valid = integrity.scan(self.source)

        bad_paths = [
            '../outside',
            '/etc/passwd',
            'sub/../outside',
            './a.txt',
            'sub//a.txt',
            'sub/a.txt/',
            'sub\\a.txt',
            'a\x00b',
            '.',
            '',
        ]
        for bad_name in bad_paths:
            with self.subTest(bad_name=bad_name):
                tampered = json.loads(json.dumps(valid))
                tampered['files'][bad_name] = tampered['files'].pop('a.txt')
                with self.assertRaises(ValueError):
                    integrity.validate(tampered)

        tampered_skipped = json.loads(json.dumps(valid))
        tampered_skipped['skipped'] = ['../escape']
        with self.assertRaises(ValueError):
            integrity.validate(tampered_skipped)

        overlap = json.loads(json.dumps(valid))
        overlap['skipped'] = ['a.txt']
        with self.assertRaises(ValueError):
            integrity.validate(overlap)

        for non_dict in ([], 'str', 123, None):
            with self.subTest(non_dict=non_dict), self.assertRaises(ValueError):
                integrity.validate(non_dict)

        bad_mutations = [
            lambda b: b.__setitem__('version', True),
            lambda b: b.__setitem__('version', 2),
            lambda b: b.__setitem__('algorithm', 'md5'),
            lambda b: b.__setitem__('extra', 1),
            lambda b: b['files']['a.txt'].__setitem__('sha256', 'A' * 64),
            lambda b: b['files']['a.txt'].__setitem__('sha256', 'abc'),
            lambda b: b['files']['a.txt'].__setitem__('size', -1),
            lambda b: b['files']['a.txt'].__setitem__('size', True),
            lambda b: b['files']['a.txt'].__setitem__('mode', 0o10000),
            lambda b: b['files']['a.txt'].__setitem__('mode', True),
            lambda b: b['files']['a.txt'].__setitem__('unknown', 0),
        ]
        for mutate in bad_mutations:
            tampered = json.loads(json.dumps(valid))
            mutate(tampered)
            with self.assertRaises(ValueError):
                integrity.validate(tampered)

    def test_read_baseline_rejects_invalid_json_duplicate_keys_and_oversize(self) -> None:
        bad_json = self.root / 'bad.json'
        bad_json.write_text('{invalid', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'Invalid baseline JSON'):
            integrity.read_baseline(bad_json)

        bad_utf8 = self.root / 'bad_utf8.json'
        bad_utf8.write_bytes(b'\xff\xfe\xfd')
        with self.assertRaisesRegex(ValueError, 'not valid UTF-8'):
            integrity.read_baseline(bad_utf8)

        dup_json = self.root / 'dup.json'
        valid = integrity.scan(self.source)
        entry_json = json.dumps(valid['files']['a.txt'])
        dup_json.write_text(
            f'{{"version":1,"algorithm":"sha256","files":{{"a.txt":{entry_json},'
            f'"a.txt":{entry_json}}},"skipped":[]}}',
            encoding='utf-8',
        )
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
            integrity.read_baseline(dup_json)

        nan_json = self.root / 'nan.json'
        nan_json.write_text(
            '{"version":1,"algorithm":"sha256","files":{"a.txt":{"sha256":"'
            + '0' * 64
            + '","size":NaN,"mode":420}},"skipped":[]}',
            encoding='utf-8',
        )
        with self.assertRaisesRegex(ValueError, 'Invalid JSON constant'):
            integrity.read_baseline(nan_json)

        fifo = self.root / 'baseline.fifo'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, 'regular file'):
            integrity.read_baseline(fifo)

        with self.assertRaisesRegex(ValueError, 'regular file'):
            integrity.read_baseline(self.root)

        oversize = self.root / 'oversize.json'
        oversize.write_text('{}', encoding='utf-8')
        with (
            mock.patch('integrity.MAX_BASELINE_BYTES', 1),
            self.assertRaisesRegex(ValueError, 'maximum supported size'),
        ):
            integrity.read_baseline(oversize)

    def test_cli_exit_codes_formats_and_logging(self) -> None:
        script = str(Path(integrity.__file__).resolve())
        baseline = self.root / 'baseline.json'
        report = self.root / 'report.json'

        help_res = subprocess.run(
            [sys.executable, script, '--help'],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)

        res = subprocess.run(
            [sys.executable, script, 'baseline', str(self.source), str(baseline)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('Baseline saved: 1 files, 0 skipped', res.stdout)
        self.assertEqual(stat.S_IMODE(baseline.stat().st_mode), 0o600)

        clean_text = subprocess.run(
            [
                sys.executable,
                script,
                'check',
                str(self.source),
                str(baseline),
                '--format',
                'text',
                '--log-format',
                'json',
                '--log-level',
                'INFO',
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(clean_text.returncode, 0, clean_text.stderr)
        self.assertIn('Status: CLEAN', clean_text.stdout)
        log_lines = [json.loads(line) for line in clean_text.stderr.strip().splitlines()]
        self.assertTrue(any(item.get('event') == 'check_completed' for item in log_lines))

        (self.source / 'a.txt').write_text('changed', encoding='utf-8')
        drift = subprocess.run(
            [
                sys.executable,
                script,
                'check',
                str(self.source),
                str(baseline),
                '--report',
                str(report),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(drift.returncode, 1, drift.stderr)
        self.assertTrue(json.loads(report.read_text(encoding='utf-8'))['has_changes'])
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)

        # Incomplete coverage without drift exits 2
        symlink_baseline = self.root / 'symlink.baseline.json'
        (self.source / 'extra_link').symlink_to('/etc/passwd')
        incomplete_base = subprocess.run(
            [
                sys.executable,
                script,
                'baseline',
                str(self.source),
                str(symlink_baseline),
                '--format',
                'json',
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(incomplete_base.returncode, 2, incomplete_base.stderr)
        self.assertEqual(json.loads(incomplete_base.stdout)['skipped_count'], 1)

        incomplete_check = subprocess.run(
            [sys.executable, script, 'check', str(self.source), str(symlink_baseline)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(incomplete_check.returncode, 2, incomplete_check.stderr)
        self.assertTrue(json.loads(incomplete_check.stdout)['incomplete'])

        # Invalid baseline JSON exits 2 without traceback
        bad_baseline = self.root / 'corrupt.json'
        bad_baseline.write_text('not-json', encoding='utf-8')
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            code = integrity.main(['check', str(self.source), str(bad_baseline)])
        self.assertEqual(code, 2)
        self.assertIn('Integrity check failed', stderr_buf.getvalue())
        self.assertNotIn('Traceback', stderr_buf.getvalue())

        # Same baseline and report path rejected cleanly
        same_stderr = io.StringIO()
        with contextlib.redirect_stderr(same_stderr):
            same_code = integrity.main(
                ['check', str(self.source), str(baseline), '--report', str(baseline)]
            )
        self.assertEqual(same_code, 2)
        self.assertIn('Report path must differ from baseline file', same_stderr.getvalue())

    def test_empty_directory_empty_file_and_deep_tree(self) -> None:
        empty_dir = self.root / 'empty_dir'
        empty_dir.mkdir()
        empty_scan = integrity.scan(empty_dir)
        self.assertEqual(empty_scan['files'], {})
        self.assertEqual(empty_scan['skipped'], [])

        empty_file = self.source / 'empty.bin'
        empty_file.write_bytes(b'')
        deep = self.source
        for idx in range(40):
            deep = deep / f'd{idx}'
            deep.mkdir()
        (deep / 'leaf.txt').write_text('leaf', encoding='utf-8')
        deep_rel = '/'.join(f'd{idx}' for idx in range(40)) + '/leaf.txt'

        scanned = integrity.scan(self.source)
        self.assertEqual(
            scanned['files']['empty.bin']['sha256'],
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        )
        self.assertEqual(scanned['files']['empty.bin']['size'], 0)
        self.assertIn(deep_rel, scanned['files'])

    def test_root_validation_rejects_invalid_targets(self) -> None:
        for invalid in (
            '',
            self.root / 'does-not-exist',
            self.source / 'a.txt',
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                integrity.scan(invalid)

        loop_a = self.root / 'loop_a'
        loop_b = self.root / 'loop_b'
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        with self.assertRaises(ValueError):
            integrity.scan(loop_a)

        with (
            mock.patch(
                'pathlib.Path.resolve',
                side_effect=RuntimeError("Symlink loop from '/tmp/x'"),
            ),
            self.assertRaisesRegex(ValueError, 'circular symlink'),
        ):
            integrity.scan(self.source)

        with (
            mock.patch(
                'pathlib.Path.resolve',
                side_effect=RuntimeError("Symlink loop from '/tmp/x'"),
            ),
            self.assertRaisesRegex(ValueError, 'circular symlink'),
        ):
            integrity.outside_tree(self.root / 'b.json', self.source)


if __name__ == '__main__':
    unittest.main()
