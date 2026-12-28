import unittest

from transfer_rate import TransferRate

NS = 1_000_000_000


class TransferRateTest(unittest.TestCase):
    def setUp(self):
        self.rate = TransferRate()

    def test_waits_for_one_second_of_observed_payload(self):
        self.assertIsNone(self.rate.observe(0, 100, 1000))
        self.assertIsNone(self.rate.observe(NS // 2, 200, 1000))
        self.assertEqual(self.rate.observe(NS, 300, 1000), (200, 4))
        self.assertEqual(self.rate.observe(NS * 2, 400, 1000), (160, 4))

    def test_stalled_without_callbacks_then_restart(self):
        self.rate.observe(0, 0, 1000)
        self.rate.observe(NS, 150, 1000)
        self.assertEqual(self.rate.estimate(3 * NS - 1), (150, 6))
        self.assertIsNone(self.rate.estimate(3 * NS))
        self.assertIsNone(self.rate.observe(4 * NS, 170, 1000))
        self.assertEqual(self.rate.observe(5 * NS, 200, 1000), (30, 27))

    def test_duplicates_do_not_extend_visibility(self):
        self.rate.observe(0, 0, 1000)
        self.rate.observe(NS, 100, 1000)
        self.assertEqual(self.rate.observe(2 * NS, 100, 1000), (100, 9))
        self.assertIsNone(self.rate.estimate(3 * NS))

    def test_complete_zero_or_invalid_payload_has_no_payload_eta(self):
        self.rate.observe(0, 0, 100)
        self.assertEqual(self.rate.observe(NS, 80, 100), (80, 1))
        for done, total in ((100, 100), (0, 0), (120, 100), (-1, 100)):
            with self.subTest(done=done, total=total):
                self.assertIsNone(self.rate.observe(2 * NS, done, total))
                self.assertIsNone(self.rate.estimate(2 * NS))

    def test_new_target_regressing_time_or_bytes_clears_previous_rate(self):
        for args in ((2 * NS, 30, 101), (NS - 1, 50, 100), (2 * NS, 10, 100)):
            with self.subTest(args=args):
                self.rate.reset()
                self.rate.observe(0, 0, 100)
                self.assertEqual(self.rate.observe(NS, 50, 100), (50, 1))
                self.assertIsNone(self.rate.observe(*args))

    def test_low_rate_rounds_eta_up(self):
        self.rate.observe(0, 0, 10)
        self.assertEqual(self.rate.observe(NS, 3, 10), (3, 3))
        self.rate.reset()
        self.assertIsNone(self.rate.estimate(NS))
