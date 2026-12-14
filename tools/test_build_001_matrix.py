"""Adversarial checks for the BUILD-001 handshake result evaluator."""
import unittest

from build_001_matrix import CLASSICAL, PQ_HYBRID, assess


class AssessTests(unittest.TestCase):
    def outcome(self, client_rc=0, server_rc=0, client_out="OK 0x00010001",
                server_out="OK 0x00010001", client_err="", server_err=""):
        return {"client_rc": client_rc, "server_rc": server_rc,
                "client_out": client_out, "server_out": server_out,
                "client_err": client_err, "server_err": server_err}

    def test_exact_profiles_required_on_both_sides(self):
        self.assertTrue(assess(self.outcome(), CLASSICAL))
        self.assertTrue(assess(self.outcome(client_out="OK 0x00020001", server_out="OK 0x00020001"), PQ_HYBRID))
        self.assertFalse(assess(self.outcome(), PQ_HYBRID))
        self.assertFalse(assess(self.outcome(server_out="OK 0x00020001"), CLASSICAL))

    def test_malformed_and_unsupported_success_claims_fail(self):
        for marker in ("OK 0xgarbage", "OK 0x00010001 trailing", "prefix OK 0x00010001", "OK 0x00010002", "OK 0X00010001"):
            with self.subTest(marker=marker):
                self.assertFalse(assess(self.outcome(client_out=marker, server_out=marker), CLASSICAL))

    def test_refusal_cannot_contain_success_evidence(self):
        refusal = self.outcome(client_rc=1, server_rc=1, client_out="", server_out="",
                               client_err="Error: early eof", server_err="Error: server rejected handshake")
        self.assertTrue(assess(refusal, None))
        for side in ("client_out", "server_out"):
            for marker in ("OK 0x00010001", "OK 0xgarbage"):
                with self.subTest(side=side, marker=marker):
                    self.assertFalse(assess(refusal | {side: marker}, None))

    def test_timeouts_crashes_and_unilateral_success_fail(self):
        refusal = self.outcome(client_rc=1, server_rc=1, client_out="", server_out="",
                               client_err="Error: early eof", server_err="Error: server rejected handshake")
        for change in ({"client_rc": 0}, {"server_rc": 0}, {"client_rc": -11},
                       {"server_rc": 134}, {"client_err": "Error: timeout"},
                       {"server_err": "Error: connection refused"}):
            with self.subTest(change=change):
                self.assertFalse(assess(refusal | change, None))


if __name__ == "__main__":
    unittest.main()
