"""Pure local presentation checks, no reads, writes or transfers."""
import os
import unittest
from unittest.mock import patch
from local_selection import matches_display_name, search_key, selection_summary
from remote_catalog import EntryKind, RemoteEntry


class SelectionSummaryTests(unittest.TestCase):
    def entry(self, kind, size):
        return RemoteEntry("Имя😀".encode(), kind, size, 0, 0)

    def test_empty(self):
        self.assertEqual(selection_summary([]), "")

    def test_two_files_exact_total(self):
        rows = [self.entry(EntryKind.FILE, 5), self.entry(EntryKind.FILE, 12)]
        expected = (("ru_RU.UTF-8", "Выбрано: 2 · файлов: 2 · папок: 0 · прочих: 0 · 17 Б (только файлы)"),
                    ("en_US.UTF-8", "Selected: 2 · files: 2 · folders: 0 · other: 0 · 17 B (files only)"))
        for locale, text in expected:
            with self.subTest(locale=locale), patch.dict(os.environ, {"LC_ALL":locale}):
                self.assertEqual(selection_summary(rows), text)

    def test_folder_and_link_not_counted_as_payload(self):
        rows = [self.entry(EntryKind.DIRECTORY, 999), self.entry(EntryKind.SYMLINK, 999), self.entry(EntryKind.FILE, 7)]
        expected = (("ru_RU.UTF-8", "Выбрано: 3 · файлов: 1 · папок: 1 · прочих: 1 · 7 Б (только файлы)"),
                    ("en_US.UTF-8", "Selected: 3 · files: 1 · folders: 1 · other: 1 · 7 B (files only)"))
        for locale, text in expected:
            with self.subTest(locale=locale), patch.dict(os.environ, {"LC_ALL":locale}):
                self.assertEqual(selection_summary(rows), text)

    def test_large_sum_no_wrap(self):
        self.assertIn("36,893,488,147,419,103,230", selection_summary(
            [self.entry(EntryKind.FILE, 2**64-1)] * 2))

class LocalSearchTests(unittest.TestCase):
    def test_unicode_case_and_normalization(self):
        self.assertTrue(matches_display_name("Отчёт — Ёлка.txt", search_key("ЁЛКА")))
        self.assertTrue(matches_display_name("Straße.txt", search_key("STRASSE")))
        self.assertTrue(matches_display_name("Документ 😀.txt", search_key("ДОКУМЕНТ")))

    def test_query_is_literal_not_regex(self):
        self.assertTrue(matches_display_name("a[1].txt", search_key("[1]")))
        self.assertFalse(matches_display_name("abc.txt", search_key(".*")))

    def test_empty_and_no_match(self):
        self.assertTrue(matches_display_name("Файл", search_key("")))
        self.assertFalse(matches_display_name("Файл", search_key("архив")))

    def test_display_escape_is_literal_and_space_preserved(self):
        self.assertTrue(matches_display_name(r"file\xFF.txt", search_key(r"\xFF")))
        self.assertFalse(matches_display_name("name", search_key(" name")))


class LocalCatalogPresentationTests(unittest.TestCase):
    def test_numeric_size_order_keeps_folder_first_and_identity(self):
        from local_selection import local_order
        rows = [RemoteEntry(name, kind, size, modified, 0) for name,kind,size,modified in (
            (b"z",EntryKind.FILE,1024,3),(b"folder",EntryKind.DIRECTORY,0,9),
            (b"a",EntryKind.FILE,10,5),(b"b",EntryKind.FILE,10,1))]
        self.assertEqual(local_order(rows,"size",False),[1,2,3,0])
        self.assertEqual(local_order(rows,"size",True),[1,0,2,3])
        self.assertEqual(local_order(rows,"modified",False),[1,3,0,2])
        self.assertEqual(local_order(rows,"name",False),[1,2,3,0])
        self.assertEqual(local_order(rows,"name",True),[1,0,3,2])
    def test_local_metadata_format(self):
        from local_selection import local_size_label, local_modified_label
        self.assertEqual(local_size_label(0,language="en"),"0 B")
        self.assertEqual(local_size_label(1024,language="en"),"1.0 KiB")
        self.assertEqual(local_size_label(1536,language="ru"),"1,5 КиБ")
        self.assertEqual(local_modified_label(0),"1970-01-01 00:00")
        self.assertEqual(local_modified_label(2**63-1),"—")


if __name__ == "__main__":
    unittest.main()
