"""Isolated synthetic archive cases; nothing is extracted or installed."""
import io
import tarfile
import unittest

from verify_bootstrap_package import (BIN, CONTROL_FILES, DATA_FILES,
                                      expected_dirs, verify_members)


def synthetic(files, change=None, extra=None, omit=None):
    entries = []
    for name in sorted(expected_dirs(files)):
        entry = tarfile.TarInfo(name)
        entry.type = tarfile.DIRTYPE
        entry.mode = 0o755
        entries.append((entry, b''))
    for name, mode in files.items():
        entry = tarfile.TarInfo(name)
        entry.mode = mode
        entries.append((entry, b'synthetic'))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for entry, content in entries:
            if entry.name == omit:
                continue
            if change:
                change(entry)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        if extra is not None:
            entry = tarfile.TarInfo(extra)
            entry.mode = 0o644
            entry.size = 1
            archive.addfile(entry, io.BytesIO(b'x'))
    stream.seek(0)
    return stream


class BootstrapPackageBoundary(unittest.TestCase):
    def test_exact_data_and_control(self):
        for files in (DATA_FILES, CONTROL_FILES):
            verify_members(synthetic(files), files)

    def test_missing_data_file(self):
        with self.assertRaises(ValueError):
            verify_members(synthetic(DATA_FILES, omit=BIN), DATA_FILES)

    def test_extra_data_file(self):
        with self.assertRaises(ValueError):
            verify_members(synthetic(DATA_FILES, extra='unrelated.txt'), DATA_FILES)

    def test_extra_control_file(self):
        with self.assertRaises(ValueError):
            verify_members(synthetic(CONTROL_FILES, extra='unexpected.txt'), CONTROL_FILES)

    def test_duplicate_file(self):
        with self.assertRaises(ValueError):
            verify_members(synthetic(CONTROL_FILES, extra='control'), CONTROL_FILES)

    def test_wrong_owner(self):
        def change(entry):
            if entry.name == BIN:
                entry.uid = 1000
        with self.assertRaises(ValueError):
            verify_members(synthetic(DATA_FILES, change=change), DATA_FILES)

    def test_wrong_mode(self):
        def change(entry):
            if entry.name == BIN:
                entry.mode = 0o775
        with self.assertRaises(ValueError):
            verify_members(synthetic(DATA_FILES, change=change), DATA_FILES)

    def test_wrong_type(self):
        def change(entry):
            if entry.name == BIN:
                entry.type = tarfile.SYMTYPE
                entry.linkname = 'unrelated'
        with self.assertRaises(ValueError):
            verify_members(synthetic(DATA_FILES, change=change), DATA_FILES)


if __name__ == '__main__':
    unittest.main()
