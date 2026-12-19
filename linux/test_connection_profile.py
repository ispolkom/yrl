import unittest

from connection_profile import ConnectionProfile, ProfileError


class ConnectionProfileTests(unittest.TestCase):
    def parse(self, host="Node.Example.", tcp="2222", udp="", spa="9",
              gatekeeper="01" * 32, executor="A2" * 32):
        return ConnectionProfile.parse(host, tcp, udp, spa, gatekeeper, executor)

    def test_dns_and_independent_role_fields(self):
        profile = self.parse()
        self.assertEqual((profile.host, profile.tcp, profile.udp, profile.spa),
                         ("node.example.", 2222, None, 9))
        self.assertEqual(profile.gatekeeper, b"\x01" * 32)
        self.assertEqual(profile.executor, b"\xa2" * 32)
        self.assertNotIn(profile.host, repr(profile))

    def test_ip_addresses(self):
        for given, normalized in (("[2001:DB8::1]", "2001:db8::1"),
                                  ("::1", "::1"), ("192.0.2.1", "192.0.2.1")):
            with self.subTest(given=given):
                self.assertEqual(self.parse(host=given).host, normalized)

    def test_host_rejects_url_endpoint_or_ambiguous_ip(self):
        for host in ("ssh://host", "host:22", "host/file", "a..b", "127.1",
                     "999.1.1.1", "[::1]:22", "::1%eth0", "é.example"):
            with self.subTest(host=host), self.assertRaises(ProfileError):
                self.parse(host=host)

    def test_optional_blank_only_and_port_boundaries(self):
        self.assertEqual(self.parse(tcp="1", udp="65535", spa=" ").udp, 65535)
        for kwargs in ({"tcp": ""}, {"tcp": "0"}, {"udp": "65536"},
                       {"spa": "+9"}, {"spa": "９"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ProfileError):
                self.parse(**kwargs)

    def test_pin_diagnostic_identifies_role_but_not_field_contents(self):
        bad = "synthetic bad input"
        for kw, role in (("gatekeeper", "Gatekeeper"), ("executor", "Executor")):
            with self.subTest(role=role), self.assertRaises(ProfileError) as error:
                self.parse(**{kw: bad})
            self.assertIn(role, str(error.exception))
            self.assertNotIn(bad, str(error.exception))
        with self.assertRaises(ProfileError):
            self.parse(executor="22 " * 32)
