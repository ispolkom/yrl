"""Source-wiring invariant for local digest display; no Android runtime or subprocess."""
from pathlib import Path
import re
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "android/app/src/main/java/org/yrl/android/LocalFilePreviewActivity.kt"


class LocalDigestStatusTests(unittest.TestCase):
    def setUp(self):
        self.text = SOURCE.read_text(encoding="utf-8")

    def test_search_and_guarded_selection_invalidate_display_together(self):
        search = re.findall(r"override fun onTextChanged\([^\n]*\)\s*\{([^\n{}]*)\}", self.text)
        choose = re.findall(r"setOnClickListener\s*\{\s*if\s*\(state\.choose\(index\)\)\s*\{([^\n{}]*)\}\s*\}", self.text)
        self.assertEqual(len(search), 1)
        self.assertEqual(len(choose), 1)
        self.assertIn("state.search(", search[0])
        self.assertIn("clearDisplayedDigest()", search[0])
        self.assertIn("clearDisplayedDigest()", choose[0])

    def test_digest_clear_resets_only_currently_owned_hash_label(self):
        helper = re.findall(r"private fun clearDisplayedDigest\(\)\s*\{([^{}]*)\}", self.text)
        self.assertEqual(len(helper), 1)
        self.assertRegex(helper[0], r'^\s*val\s+wasCurrentHash\s*=\s*digest\.text\.isNotEmpty\(\)\s*'
            r'&&\s*status\.text\.toString\(\)\s*==\s*displayedHashStatus\s*'
            r'digest\.text\s*=\s*""\s*displayedHashStatus\s*=\s*null\s*'
            r'if\s*\(wasCurrentHash\)\s*status\.text\s*=\s*selectionStatus\(\)\s*$')

    def test_hash_status_ownership_captured_on_success_and_cleared_on_start(self):
        self.assertRegex(self.text, r'private var displayedHashStatus\s*:\s*String\?\s*=\s*null')
        self.assertRegex(self.text, r'displayedHashStatus\s*=\s*null\s*;\s*digest\.text\s*=\s*""\s*;\s*status\.text\s*=\s*getString\(R\.string\.local_files_hashing\)')
        self.assertRegex(self.text, r'val hashStatus\s*=\s*getString\(R\.string\.local_files_hash_done,result\.bytes\)\s*;\s*'
            r'displayedHashStatus\s*=\s*hashStatus\s*;\s*status\.text\s*=\s*hashStatus\s*;\s*digest\.text\s*=\s*result\.sha256')


if __name__ == "__main__":
    unittest.main()
