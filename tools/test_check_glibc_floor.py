import unittest

from check_glibc_floor import check, needed_glibc, numeric_version


def sample(*tags):
    return (
        "Version definition section '.gnu.version_d':\n"
        "  0x0010: Name: GLIBC_9.99 Flags: none Version: 2\n"
        "Version needs section '.gnu.version_r':\n"
        "  0x0000: File: libc.so.6 Cnt: 3\n"
        + "".join(f"  0x0020: Name: {tag} Flags: none Version: 4\n" for tag in tags)
    )


class FloorTests(unittest.TestCase):
    def test_numeric_comparison_and_exact_floor(self):
        floor = numeric_version("2.36")
        self.assertEqual(check(sample("GLIBC_2.9", "GLIBC_2.36"), floor), [])
        self.assertEqual(check(sample("GLIBC_2.39", "GLIBC_2.34"), floor), ["GLIBC_2.39"])

    def test_only_needed_versions_count(self):
        self.assertEqual(needed_glibc(sample("GLIBC_2.34")), {"GLIBC_2.34"})

    def test_unknown_markers_fail_closed(self):
        self.assertEqual(check(sample("GLIBC_PRIVATE"), (2, 36)), ["GLIBC_PRIVATE"])

    def test_no_glibc_evidence_fails_closed(self):
        for text in ("not an ELF", sample("GCC_3.0")):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    check(text, (2, 36))
