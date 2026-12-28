"""Synthetic, local-only connection history. No network or real profile state."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from local_profile_metadata import Entry, Book, ProfileStore, MetadataError, RouteDraft, HistoryEntry, decode


class ConnectionHistoryMetadataTests(unittest.TestCase):
    def test_roundtrip_history_does_not_duplicate_route_or_credentials(self):
        draft=RouteDraft('node.example',2222,None,None)
        named=Entry('0'*32,'Лаборатория',True,draft)
        initial=Book((named,));history=initial.record(named.id,draft,1700000000000)
        self.assertEqual(history.history,(HistoryEntry(named.id,1700000000000),))
        with TemporaryDirectory() as tmp:
            store=ProfileStore(Path(tmp)/'yrl'/'profile-metadata.json')
            self.assertTrue(store.save(initial));self.assertTrue(store.save(history,expected=initial))
            self.assertEqual(store.load(),history)
            obj=json.loads(store.path.read_bytes());self.assertEqual(obj['version'],3)
            self.assertEqual(set(obj['history'][0]),{'profile_id','time'})
            self.assertNotIn('node.example',json.dumps(obj['history']))
            cleared=history.with_history(());self.assertTrue(store.save(cleared,expected=history))
            self.assertEqual(store.load(),initial);self.assertEqual(json.loads(store.path.read_bytes())['version'],2)
    def test_bounded_and_unknown_when_address_or_profile_changes(self):
        route=RouteDraft('node.example',2222,None,None);named=Entry('0'*32,'Label',False,route);book=Book((named,))
        for i in range(40):book=book.record(named.id,route,1700000000000+i)
        self.assertEqual(len(book.history),32);self.assertEqual(book.history[0].time,1700000000008)
        different=RouteDraft('other.example',2222,None,None)
        self.assertIsNone(book.record(named.id,different,1700000000050).history[-1].profile_id)
        reidentified=book.with_entries((Entry('1'*32,'Label',False,different),))
        self.assertIsNone(reidentified.history_name(book.history[0]));self.assertEqual(book.history_name(book.history[0]),'Label')
    def test_bad_history_refused_no_silent_repair(self):
        for event in [('x'*32,1),(None,True),(None,0),(None,253402300800000)]:
            with self.subTest(event=event),self.assertRaises(MetadataError):HistoryEntry(*event)
        obj={'version':3,'entries':[],'history':[{'profile_id':None,'time':1700000000000,'password':'synthetic'}]}
        with self.assertRaises(MetadataError):decode(json.dumps(obj).encode())
        obj['history'][0].pop('password');obj['history']*=33
        with self.assertRaises(MetadataError):decode(json.dumps(obj).encode())

if __name__=='__main__':unittest.main()
