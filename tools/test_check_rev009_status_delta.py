"""Reporting-only controls. All records are artificial."""
import unittest
from check_rev009_status_delta import IDS, summarize


def table(rows=None):
    if rows is None:
        rows = [(key, 'LAB_ONLY', 'LAB_ONLY') for key in IDS]
    return ('| Requirement | Previous → current |\n|---|---|\n' +
            ''.join(f'| {key} | {before} → {after} |\n'
                    for key, before, after in rows) + '\n')


class StatusDeltaTests(unittest.TestCase):
    def setUp(self):
        self.rows = [(key, 'LAB_ONLY', 'LAB_ONLY') for key in IDS]

    def test_count_all_ids(self):
        result = summarize(table())
        self.assertEqual(result['counts']['ПРОВЕРЕНО ЛАБОРАТОРНО'], 17)
        self.assertEqual(sum(result['counts'].values()), 17)
        self.assertEqual(result['changes'], [])

    def test_continuity_and_change(self):
        self.rows[1] = (IDS[1], 'LAB_ONLY', 'ПРОВЕРЕНО ЧАСТИЧНО (component)')
        result = summarize(table() + table(self.rows))
        self.assertEqual(result['counts']['ПРОВЕРЕНО ЧАСТИЧНО'], 1)
        self.assertEqual(result['changes'][0]['id'], IDS[1])

    def test_report_lists_all_17_individual_statuses_and_changes(self):
        self.rows[1] = (IDS[1], 'LAB_ONLY', 'PARTIAL_INSTALLED')
        result = summarize(table() + table(self.rows))
        self.assertEqual([row['id'] for row in result['requirements']], list(IDS))
        self.assertEqual(result['status_tables'], 2)
        changed = [row for row in result['requirements'] if row['changed']]
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]['id'], IDS[1])
        self.assertEqual(changed[0]['previous'], 'ПРОВЕРЕНО ЛАБОРАТОРНО')
        self.assertEqual(changed[0]['current'], 'ПРОВЕРЕНО ЧАСТИЧНО')
        self.assertEqual(sum(row['changed'] for row in result['requirements']), len(result['changes']))

    def test_missing(self):
        with self.assertRaises(ValueError):
            summarize(table(self.rows[:-1]))

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            summarize(table(self.rows + self.rows[:1]))

    def test_unknown(self):
        self.rows[0] = ('CP99-OTHER', 'LAB_ONLY', 'LAB_ONLY')
        with self.assertRaises(ValueError):
            summarize(table(self.rows))

    def test_invalid_label(self):
        self.rows[0] = (IDS[0], 'LAB_ONLY', 'PASS')
        with self.assertRaises(ValueError):
            summarize(table(self.rows))

    def test_discontinuous(self):
        self.rows[1] = (IDS[1], 'PARTIAL_INSTALLED', 'LAB_ONLY')
        with self.assertRaises(ValueError):
            summarize(table() + table(self.rows))

    def test_empty(self):
        with self.assertRaises(ValueError):
            summarize('No status table.')


if __name__ == '__main__':
    unittest.main()
