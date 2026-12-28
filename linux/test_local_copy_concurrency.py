"""Concurrent copies of artificial, explicitly selected local files only."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from local_copy import CopyCancelled, CopyExists, copy_new_local


class LocalCopyConcurrencyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sources = [self.root / "Яна.txt", self.root / "Отчёт.txt"]
        self.payloads = [b"fixture A" * 1024, b"fixture B" * 1024]
        for path, data in zip(self.sources, self.payloads):
            path.write_bytes(data)

    def concurrent_copy(self, destinations, cancel_first=False):
        ready = threading.Barrier(2, timeout=5)
        events = [threading.Event(), threading.Event()]

        def run(index):
            source = self.sources[index]
            info = source.stat()

            def progress(phase, done, total):
                if phase == "verify" and done == total:
                    ready.wait()
                    if index == 0 and cancel_first:
                        events[index].set()

            try:
                value = copy_new_local(os.fsencode(source), info.st_size,
                                       int(info.st_mtime), os.fsencode(destinations[index]),
                                       events[index], progress)
            except (CopyCancelled, CopyExists) as exc:
                return exc
            return value

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(run, index) for index in range(2)]
            return [future.result(timeout=10) for future in futures]

    def assert_sources_and_cleanup(self):
        self.assertEqual([path.read_bytes() for path in self.sources], self.payloads)
        self.assertEqual(list(self.root.glob(".yrl-local-*")), [])

    def test_exactly_one_publication_same_destination(self):
        dest = self.root / "Новое имя.txt"
        # Both independent copies reach verification before either can publish.
        for _ in range(8):
            with self.subTest(iteration=_):
                results = self.concurrent_copy([dest, dest])
                refused = [index for index, result in enumerate(results)
                           if isinstance(result, CopyExists)]
                self.assertEqual(len(refused), 1)
                winner = 1 - refused[0]
                self.assertEqual(dest.read_bytes(), self.payloads[winner])
                self.assertEqual(results[winner].sha256,
                                 hashlib.sha256(self.payloads[winner]).hexdigest())
                self.assertFalse(results[winner].warning)
                self.assert_sources_and_cleanup()
                dest.unlink()

    def test_cancellation_does_not_affect_other_destination(self):
        destinations = [self.root / "Отмена.txt", self.root / "Завершено.txt"]
        results = self.concurrent_copy(destinations, cancel_first=True)
        self.assertIsInstance(results[0], CopyCancelled)
        self.assertFalse(destinations[0].exists())
        self.assertEqual(destinations[1].read_bytes(), self.payloads[1])
        self.assertEqual(results[1].sha256, hashlib.sha256(self.payloads[1]).hexdigest())
        self.assertFalse(results[1].warning)
        self.assert_sources_and_cleanup()


if __name__ == "__main__":
    unittest.main()
