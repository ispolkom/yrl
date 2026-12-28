import unittest

from session_state import Phase, SessionState


class SessionStateTests(unittest.TestCase):
    def test_authentication_and_graceful_stop(self):
        s = SessionState()
        first = s.begin()
        self.assertIs(s.phase, Phase.AUTHENTICATING)
        self.assertIsNone(s.begin())
        self.assertTrue(s.authenticated(first))
        self.assertIs(s.phase, Phase.CONNECTED)
        self.assertEqual(s.request_stop(), first)
        self.assertIs(s.phase, Phase.STOPPING)
        self.assertIsNone(s.request_stop())
        self.assertIsNone(s.begin())
        self.assertTrue(s.stopped(first))
        self.assertIs(s.phase, Phase.IDLE)

    def test_delayed_success_after_cancel_does_not_connect(self):
        s = SessionState()
        first = s.begin()
        self.assertEqual(s.request_stop(), first)
        self.assertFalse(s.authenticated(first))
        self.assertIs(s.phase, Phase.STOPPING)
        self.assertIsNone(s.begin())
        self.assertTrue(s.stopped(first))
        self.assertGreater(s.begin(), first)

    def test_old_result_cannot_take_over_or_stop_new_attempt(self):
        s = SessionState()
        first = s.begin()
        self.assertTrue(s.stopped(first))
        current = s.begin()
        self.assertFalse(s.authenticated(first))
        self.assertFalse(s.stopped(first))
        self.assertIs(s.phase, Phase.AUTHENTICATING)
        self.assertTrue(s.authenticated(current))
        self.assertFalse(s.stopped(first))
        self.assertIs(s.phase, Phase.CONNECTED)

    def test_failure_after_session_loss_unblocks_new_attempt(self):
        s = SessionState()
        self.assertFalse(s.stopped(None))
        first = s.begin()
        self.assertTrue(s.authenticated(first))
        self.assertTrue(s.stopped(first))
        self.assertFalse(s.stopped(first))
        self.assertIs(s.phase, Phase.IDLE)
        self.assertIsNotNone(s.begin())
