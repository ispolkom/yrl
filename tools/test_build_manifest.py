"""Check feature-closure validation without a substitute executable probe."""
import unittest

from build_manifest import expected


class CoreDescriptionTests(unittest.TestCase):
    def value(self):
        return {"compiled": {"cargo_features": [], "wire_format": "legacy-v1",
                             "crypto_profiles": ["0x00010001"]}}

    def test_valid_legacy_description(self):
        expected(self.value(), "")

    def test_forged_wire_rejected_for_its_contents(self):
        value = self.value()
        value["compiled"]["wire_format"] = "negotiated-v1"
        with self.assertRaisesRegex(ValueError, "wire description conflicts"):
            expected(value, "")

    def test_forged_profile_rejected_for_its_contents(self):
        value = self.value()
        value["compiled"]["crypto_profiles"].append("0x00020001")
        with self.assertRaisesRegex(ValueError, "profile description conflicts"):
            expected(value, "")

    def test_forged_feature_closure_rejected_for_its_contents(self):
        value = self.value()
        value["compiled"]["cargo_features"] = ["pq-hybrid"]
        with self.assertRaisesRegex(ValueError, "feature mismatch"):
            expected(value, "")


if __name__ == "__main__":
    unittest.main()
