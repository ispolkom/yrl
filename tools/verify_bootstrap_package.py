#!/usr/bin/env python3
"""Verify the generated check-only bootstrap DEB without extracting it."""
import pathlib
import subprocess
import sys
import tarfile

DOC = 'usr/share/doc/yrl-activation-bootstrap-preview'
BIN = 'usr/libexec/yrl/activation/bootstrap'
DATA_FILES = {BIN: 0o755, f'{DOC}/BUILD-IDENTITY': 0o644,
              f'{DOC}/README.md': 0o644, f'{DOC}/copyright': 0o644}
CONTROL_FILES = {'control': 0o644}
MAX_UNPACKED = 32 * 1024 * 1024


def expected_dirs(files):
    return {'.'} | {str(p) for name in files for p in pathlib.PurePosixPath(name).parents}


def verify_members(stream, files):
    dirs = expected_dirs(files)
    expected = dirs | set(files)
    seen = set()
    total = 0
    with tarfile.open(fileobj=stream, mode='r|*') as archive:
        for entry in archive:
            name = entry.name.removeprefix('./') or '.'
            if name not in expected or name in seen:
                raise ValueError('unexpected or duplicate archive entry')
            if entry.uid != 0 or entry.gid != 0:
                raise ValueError('archive entry is not root-owned')
            if name in dirs:
                if not entry.isdir() or entry.mode != 0o755 or entry.size != 0:
                    raise ValueError('unexpected directory metadata')
            else:
                if entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or entry.mode != files[name] or entry.size <= 0:
                    raise ValueError('unexpected file metadata')
                total += entry.size
                if total > MAX_UNPACKED:
                    raise ValueError('archive exceeds preview size bound')
            seen.add(name)
    if seen != expected:
        raise ValueError('incomplete archive boundary')


def verify_archive(package, option, files):
    with subprocess.Popen(['dpkg-deb', option, str(package)], stdout=subprocess.PIPE) as proc:
        try:
            verify_members(proc.stdout, files)
            # tarfile stops at logical end; require the producer to complete.
            while proc.stdout.read(65536):
                pass
        except BaseException:
            proc.kill()
            raise
        if proc.wait() != 0:
            raise ValueError('dpkg-deb could not read archive')


def verify(package):
    verify_archive(package, '--ctrl-tarfile', CONTROL_FILES)
    verify_archive(package, '--fsys-tarfile', DATA_FILES)


def main(argv):
    if len(argv) != 2:
        print('usage: verify_bootstrap_package.py PACKAGE.deb', file=sys.stderr)
        return 2
    try:
        verify(pathlib.Path(argv[1]))
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f'bootstrap package boundary refused: {error}', file=sys.stderr)
        return 1
    print('bootstrap package boundary verified (4 data files; control only)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
