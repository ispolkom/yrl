"""Exercise only the isolated metadata predicate, never installation/removal."""
import pathlib
import shlex
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRIES = ('deploy/install.sh', 'deploy/deb/preinst', 'deploy/deb/prerm')
BEGIN = '# BEGIN ordinary-mode guard'
END = '# END ordinary-mode guard'


def guard_source(filename):
    text = (ROOT / filename).read_text()
    return text.split(BEGIN, 1)[1].split('\n', 1)[1].split(END, 1)[0]


class OrdinaryDeployBoundary(unittest.TestCase):
    def test_exact_shared_predicate_and_entry_wiring(self):
        expected = guard_source(ENTRIES[0])
        for filename in ENTRIES[1:]:
            self.assertEqual(expected, guard_source(filename))
        for filename, verbs in zip(ENTRIES, (('prepare', 'fix', 'start', 'stop', 'remove'), ('install',), ('remove',))):
            text = (ROOT / filename).read_text()
            for verb in verbs:
                self.assertRegex(text, rf'(?m)^\s*{verb}\)\n\s*ordinary_mode_guard\n')
        text = (ROOT / ENTRIES[0]).read_text()
        self.assertIn('ask "Continue?"\n  ordinary_mode_guard\n', text)
        for verb in ('check', 'status'):
            self.assertNotRegex(text, rf'(?m)^\s*{verb}\)\n\s*ordinary_mode_guard\n')

    def run_guard(self, parent, *, unavailable=False):
        # Substitute the fixed path only in this test's copy of the function.
        text = guard_source(ENTRIES[0]).replace('/var/lib', shlex.quote(str(parent)))
        self.assertNotIn('/var/lib', text)
        if unavailable:
            text = 'find() { return 1; }\n' + text
        return subprocess.run(['/bin/sh', '-eu'], input=text + '\nordinary_mode_guard\n',
                              text=True, capture_output=True, timeout=5)

    def test_absence_with_unrelated_entries_is_ordinary(self):
        with tempfile.TemporaryDirectory() as d:
            parent = pathlib.Path(d)
            (parent / 'other').write_bytes(b'artificial')
            r = self.run_guard(parent)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((parent / 'other').read_bytes(), b'artificial')

    def test_layout_entries_refused_without_modification(self):
        for kind in ('directory', 'file', 'symlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                parent = pathlib.Path(d)
                layout = parent / 'yrl-activation'
                if kind == 'directory':
                    layout.mkdir()
                elif kind == 'file':
                    layout.write_bytes(b'artificial')
                else:
                    layout.symlink_to(parent / 'nonexistent')
                before = layout.lstat()
                r = self.run_guard(parent)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn('managed activation layout exists', r.stderr)
                after = layout.lstat()
                self.assertEqual((before.st_ino, before.st_mode, before.st_size), (after.st_ino, after.st_mode, after.st_size))
                if kind == 'file':
                    self.assertEqual(layout.read_bytes(), b'artificial')

    def test_indeterminate_parent_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            parent = pathlib.Path(d)
            link = parent / 'link'
            link.symlink_to(parent)
            self.assertNotEqual(self.run_guard(parent / 'missing').returncode, 0)
            self.assertNotEqual(self.run_guard(link).returncode, 0)
            self.assertNotEqual(self.run_guard(parent, unavailable=True).returncode, 0)


if __name__ == '__main__':
    unittest.main()
