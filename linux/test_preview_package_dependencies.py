"""The UI package must provide its GTK theme dependencies even without Recommends."""
import pathlib
import unittest


class PreviewPackageDependencies(unittest.TestCase):
    def test_svg_loader_is_a_hard_dependency(self):
        builder = pathlib.Path(__file__).with_name('build-preview-deb.sh').read_text()
        lines = [line for line in builder.splitlines() if line.startswith('Depends: ')]
        self.assertEqual(len(lines), 1)
        dependencies = {item.strip() for item in lines[0].removeprefix('Depends: ').split(',')}
        self.assertTrue({'python3', 'python3-gi', 'gir1.2-gtk-3.0', 'librsvg2-common'} <= dependencies)


if __name__ == '__main__':
    unittest.main()
