"""Static source policy checks. Never start, install or query a service."""
from pathlib import Path, PurePosixPath
import unittest

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = PurePosixPath("/var/lib/yrl-activation")
ROLES = ("audit", "broker", "executor", "firewall", "gatekeeper", "update")


def service_fields(text):
    section = None
    entries = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1]
        elif section == "Service" and stripped and not stripped.startswith(("#", ";")):
            key, eq, value = stripped.partition("=")
            if eq:
                entries.setdefault(key, []).append(value)
    return entries


def tokens(entries, key):
    return [word for value in entries.get(key, []) for word in value.split()]


class OrdinaryUnitActivationView(unittest.TestCase):
    def fields(self, role):
        return service_fields((ROOT / "deploy/systemd" / f"yrl-{role}.service").read_text())

    def test_explicit_read_only_optional_existing_layout(self):
        for role in ROLES:
            with self.subTest(role=role):
                fields = self.fields(role)
                self.assertIn("-" + str(LAYOUT), tokens(fields, "ReadOnlyPaths"))
                self.assertNotIn("", fields["ReadOnlyPaths"])

    def test_no_overlapping_writable_or_hidden_path(self):
        for role in ROLES:
            with self.subTest(role=role):
                fields = self.fields(role)
                for key in ("ReadWritePaths", "InaccessiblePaths", "TemporaryFileSystem"):
                    for raw in tokens(fields, key):
                        path = PurePosixPath(raw.lstrip("-+").split(":", 1)[0])
                        self.assertFalse(path == LAYOUT or path in LAYOUT.parents or LAYOUT in path.parents,
                                         f"{role}: unexpected overlapping {key}")

    def test_existing_capability_and_core_restrictions_remain(self):
        for role in ROLES:
            with self.subTest(role=role):
                fields = self.fields(role)
                self.assertEqual(fields["NoNewPrivileges"], ["yes"])
                self.assertEqual(fields["LimitCORE"], ["0"])
                self.assertNotIn("CAP_SYS_ADMIN", tokens(fields, "CapabilityBoundingSet"))
        self.assertEqual(tokens(self.fields("executor"), "CapabilityBoundingSet"), ["CAP_SETUID", "CAP_SETGID"])

if __name__ == "__main__":
    unittest.main()
