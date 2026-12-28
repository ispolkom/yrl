"""Local-only queue regression on explicitly created synthetic files."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from local_copy import CopyCleanupError, CopyError, LocalCopyResult, copy_new_local
from local_copy_queue import MAX_FILES, MAX_TOTAL_BYTES, State, plan, run
from local_integrity import MAX_BYTES


class LocalQueueTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dest = self.root / "dest"
        self.dest.mkdir()
        self.sources = [self.root / "Яна.txt", self.root / "😀.txt", self.root / "empty"]
        self.payloads = [b"first" * 1024, b"second" * 100, b""]
        for path, data in zip(self.sources, self.payloads):
            path.write_bytes(data)
        self.selected = [(os.fsencode(p), p.stat().st_size, int(p.stat().st_mtime)) for p in self.sources]
        self.items = plan(self.selected, os.fsencode(self.dest))
        self.cancel = threading.Event()
        self.samples = []

    def execute(self, **kw):
        return run(self.items, self.cancel, self.samples.append, **kw)

    def verify_sources(self):
        self.assertEqual([p.read_bytes() for p in self.sources], self.payloads)
        self.assertEqual(list(self.dest.glob('.yrl-local-*')), [])

    def test_exact_bytes_and_progress(self):
        final = self.execute()
        self.assertEqual([x.state for x in final], [State.SAVED] * 3)
        for row, data in zip(final, self.payloads):
            self.assertEqual(Path(os.fsdecode(row.destination)).read_bytes(), data)
            self.assertEqual(row.sha256, hashlib.sha256(data).hexdigest())
        self.assertTrue(any(x[0].state is State.VERIFY for x in self.samples))
        self.verify_sources()

    def test_existing_filename_refuses_and_continues(self):
        old = self.dest / self.sources[1].name
        old.write_bytes(b'preserve')
        final = self.execute()
        self.assertEqual([x.state for x in final], [State.SAVED, State.EXISTS, State.SAVED])
        self.assertEqual(old.read_bytes(), b'preserve')
        self.verify_sources()

    def test_cancel_before_first(self):
        self.cancel.set()
        self.assertEqual([x.state for x in self.execute()], [State.SKIPPED] * 3)
        self.assertEqual(list(self.dest.iterdir()), [])
        self.verify_sources()

    def test_cancel_at_second_verification_preserves_first(self):
        def watch(rows):
            self.samples.append(rows)
            if rows[1].state is State.VERIFY:
                self.cancel.set()
        final = run(self.items, self.cancel, watch)
        self.assertEqual([x.state for x in final], [State.SAVED, State.CANCELLED, State.SKIPPED])
        self.assertEqual((self.dest / self.sources[0].name).read_bytes(), self.payloads[0])
        self.assertEqual(len(list(self.dest.iterdir())), 1)
        self.verify_sources()

    def test_cancel_selected_file_keeps_previous_and_runs_next(self):
        events = tuple(threading.Event() for _ in self.items)

        def watch(rows):
            if rows[1].state is State.VERIFY:
                events[1].set()

        final = run(self.items, self.cancel, watch, item_cancellations=events)
        self.assertEqual([x.state for x in final], [State.SAVED, State.CANCELLED, State.SAVED])
        self.assertFalse((self.dest / self.sources[1].name).exists())
        self.assertEqual((self.dest / self.sources[0].name).read_bytes(), self.payloads[0])
        self.assertTrue((self.dest / self.sources[2].name).is_file())
        self.verify_sources()

    def test_unknown_stops_remaining(self):
        with patch('local_copy_queue.copy_new_local', side_effect=CopyCleanupError('synthetic')) as fake:
            final = self.execute(copy=fake)
        self.assertEqual([x.state for x in final], [State.UNCERTAIN, State.SKIPPED, State.SKIPPED])
        self.assertEqual(fake.call_count, 1)
        self.verify_sources()

    def test_invalid_local_result_is_uncertain_and_stops_queue(self):
        expected=self.items[0].size
        digest=hashlib.sha256(self.payloads[0]).hexdigest()
        for invalid in (LocalCopyResult(expected-1,digest,False),
                        LocalCopyResult(expected,'not-a-digest',False),
                        LocalCopyResult(expected,digest,'unknown'),
                        None):
            with self.subTest(invalid=invalid):
                with patch('local_copy_queue.copy_new_local',return_value=invalid) as fake:
                    final=self.execute(copy=fake)
                self.assertEqual([x.state for x in final],[State.UNCERTAIN,State.SKIPPED,State.SKIPPED])
                self.assertEqual(final[0].sha256,'')
                self.assertEqual(fake.call_count,1)
                self.verify_sources()

    def test_publication_warning_stops_remaining_but_keeps_digest(self):
        def warning(*a):
            actual = copy_new_local(*a)
            return LocalCopyResult(actual.bytes_copied, actual.sha256, True)
        final = self.execute(copy=warning)
        self.assertEqual([x.state for x in final], [State.WARNING, State.SKIPPED, State.SKIPPED])
        self.assertEqual(final[0].sha256, hashlib.sha256(self.payloads[0]).hexdigest())
        self.verify_sources()

    def test_no_space_keeps_next_small_file_and_counts_error(self):
        from local_copy import CopyNoSpace
        from local_copy_queue import summarize
        calls=0
        def copy(*args):
            nonlocal calls
            calls+=1
            if calls==1:raise CopyNoSpace("insufficient space")
            return copy_new_local(*args)
        rows=self.execute(copy=copy)
        self.assertEqual([r.state for r in rows],[State.NO_SPACE,State.SAVED,State.SAVED])
        self.assertFalse((self.dest/self.sources[0].name).exists())
        self.assertEqual((self.dest/self.sources[1].name).read_bytes(),self.payloads[1])
        value=summarize(rows,finished=True)
        self.assertEqual((value.failed,value.no_space,value.saved,value.status),(1,1,2,"partial_error"))
        self.verify_sources()

    def test_summary_cancelled_partial_and_no_unearned_completion(self):
        from dataclasses import replace
        from local_copy_queue import summarize
        base=self.items[0]
        rows=(replace(base,state=State.SAVED),replace(base,state=State.CANCELLED),*(replace(base,state=State.SKIPPED) for _ in range(30)))
        value=summarize(rows,finished=True)
        self.assertEqual((value.saved,value.processed,value.skipped,value.cancelled),(1,2,30,1))
        self.assertEqual(value.saved_fraction,1/32)
        self.assertEqual(value.saved_bytes,base.size)
        self.assertEqual(value.status,"partial_cancelled")
    def test_summary_empty_file_and_ambiguous_results(self):
        from dataclasses import replace
        from local_copy_queue import summarize
        a,b=self.items[0],self.items[2]
        complete=summarize((replace(a,state=State.SAVED),replace(b,state=State.SAVED)),finished=True)
        self.assertEqual((complete.status,complete.saved_fraction),("success",1))
        for state,status in ((State.FAILED,"partial_error"),(State.EXISTS,"partial_conflict"),(State.UNCERTAIN,"uncertain"),(State.WARNING,"partial_warning")):
            with self.subTest(state=state):
                value=summarize((replace(a,state=State.SAVED),replace(b,state=state)),finished=True)
                self.assertEqual((value.status,value.saved_fraction,value.saved_bytes),(status,.5,a.size))
        self.assertEqual(summarize((replace(b,state=State.SKIPPED),),finished=True).status,"cancelled")
        self.assertEqual(summarize((a,),finished=True).status,"uncertain")

    def test_finished_snapshot_counts_unresolved_separately(self):
        from dataclasses import replace
        from local_copy_queue import summarize
        a, b, c = self.items
        rows = (replace(a, state=State.SAVED), replace(b, state=State.UNCERTAIN),
                replace(c, state=State.COPY), replace(c, state=State.VERIFY), c)
        result = summarize(rows, finished=True)
        self.assertEqual((result.saved, result.processed, result.uncertain, result.unresolved, result.skipped), (1, 2, 1, 3, 0))
        self.assertEqual((result.status, result.saved_fraction, result.saved_bytes), ("uncertain", .2, a.size))
        self.assertEqual(summarize((c,), finished=False).status, "waiting")

    def test_plan_rejects_duplicate_and_limit(self):
        for selected in ([], self.selected + [self.selected[0]],
                         [(f'/fixture/{i}'.encode(), 1, 0) for i in range(MAX_FILES+1)],
                         [(f'/fixture/{i}'.encode(), MAX_BYTES, 0) for i in range(MAX_TOTAL_BYTES//MAX_BYTES+1)]):
            with self.assertRaises(CopyError):
                plan(selected, os.fsencode(self.dest))
        with self.assertRaises(CopyError):
            plan(self.selected, b'relative')
        self.verify_sources()


if __name__ == '__main__':
    unittest.main()
