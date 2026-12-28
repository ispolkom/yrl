"""Artificial status tables; never interpret the outcome as acceptance."""
import unittest
from check_rev009_status_delta import IDS, summarize


def synthetic_table(evidence=False):
    heading = "| Requirement | Previous → current |"
    separator = "|---|---|"
    if evidence:
        heading += " Missing evidence |"
        separator += "---|"
    data = [
        f"| {key} | LAB_ONLY → LAB_ONLY |" +
        (" awaiting evidence |" if evidence else "")
        for key in IDS
    ]
    return [heading, separator, *data]


class StatusFraming(unittest.TestCase):
    def test_damaged_two_column_row_is_rejected(self):
        rows = synthetic_table()
        # The invalid final label must not become valid by dropping its
        # final character simply because a closing delimiter is missing.
        rows[2] = f"| {IDS[0]} | LAB_ONLY → LAB_ONLYx"
        with self.assertRaisesRegex(ValueError, "malformed requirement row framing"):
            summarize("\n".join(rows))

    def test_truncated_three_column_row_is_rejected(self):
        rows = synthetic_table(evidence=True)
        rows[2] = f"| {IDS[0]} | LAB_ONLY → LAB_ONLY | awaiting evidence"
        with self.assertRaisesRegex(ValueError, "malformed requirement row framing"):
            summarize("\n".join(rows))

    def test_valid_annotations_and_trailing_whitespace(self):
        for evidence in (False, True):
            with self.subTest(evidence=evidence):
                rows = synthetic_table(evidence=evidence)
                rows[2] = f"| {IDS[0]} | LAB_ONLY → ПРОВЕРЕНО ЛАБОРАТОРНО (synthetic note) |"
                if evidence:
                    rows[2] += " ожидание доказательств |"
                rows[2] += " \t "
                result = summarize("\n".join(rows))
                self.assertEqual(result["scope"], "REPORTING_ONLY; not proof or independent acceptance")
                self.assertEqual(result["total"], 17)
                self.assertEqual(result["status_tables"], 1)
                self.assertEqual(result["counts"]["ПРОВЕРЕНО ЛАБОРАТОРНО"], 17)
                self.assertEqual(result["changes"], [])
                self.assertEqual([x["id"] for x in result["requirements"]], list(IDS))
