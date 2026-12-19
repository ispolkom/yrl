import json
import unittest
from unittest.mock import patch, call
import subprocess
import sys

from build_info import BuildInfoError, MANAGED_CLIENT, MAX_DOCUMENT, inspect_managed_client, parse


def example(**changes):
    values = dict(schema_version=1, component_role="client", target_os="linux",
                  source_tree_clean=True, yrl_version="0.0.1",
                  git_commit="a"*40, target="x86_64-unknown-linux-gnu",
                  cargo_lock_sha256="b"*64, effective_policy=None)
    values.update(changes)
    return json.dumps(values).encode()


class BuildInfoTests(unittest.TestCase):
    def test_only_public_provenance_fields(self):
        info = parse(example(extra="not selected"))
        self.assertEqual((info.version, info.revision, info.clean, info.lock),
                         ("0.0.1", "a"*40, True, "b"*64))
        self.assertNotIn("not selected", repr(info))

    def test_schema_or_non_client_rejected(self):
        for changes in (dict(component_role="server"), dict(target_os="windows"),
                        dict(schema_version=True), dict(effective_policy={}),
                        dict(source_tree_clean="true"), dict(git_commit="unknown")):
            with self.subTest(changes=changes), self.assertRaises(BuildInfoError):
                parse(example(**changes))

    def test_unknown_revision_is_not_clean(self):
        self.assertFalse(parse(example(git_commit="unknown", source_tree_clean=False)).clean)

    def test_invalid_unicode_markup_digest_and_duplicate_rejected(self):
        for data in (b"\xff", example(yrl_version="<b>0.0.1</b>"), example(cargo_lock_sha256="b"),
                     b'{"schema_version": 1, ' + example()[1:]):
            with self.subTest(data=data), self.assertRaises(BuildInfoError):
                parse(data)

    def test_document_size_cap(self):
        with self.assertRaisesRegex(BuildInfoError, "size limit"):
            parse(b" "*(MAX_DOCUMENT+1))

    def test_missing_fixed_client_without_shell_or_inherited_environment(self):
        with patch("build_info.subprocess.Popen", side_effect=FileNotFoundError) as proc:
            with self.assertRaisesRegex(BuildInfoError, "not installed"):
                inspect_managed_client()
        self.assertEqual(proc.call_args, call([MANAGED_CLIENT, "build-capabilities"],
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL, env={"LC_ALL": "C"},
                                            close_fds=True))


    def test_real_bounded_child_process(self):
        for body, result in (
            ("print(" + repr(example().decode()) + ")", "0.0.1"),
            ("print('x' * 20000)", "size limit"),
            ("raise SystemExit(7)", "could not report"),
        ):
            with self.subTest(result=result):
                actual_popen = subprocess.Popen
                def run_fixture(*_args, **kwargs):
                    return actual_popen([sys.executable, "-c", body], **kwargs)
                with patch("build_info.subprocess.Popen", side_effect=run_fixture):
                    if result == "0.0.1":
                        self.assertEqual(inspect_managed_client().version, result)
                    else:
                        with self.assertRaisesRegex(BuildInfoError, result):
                            inspect_managed_client()
