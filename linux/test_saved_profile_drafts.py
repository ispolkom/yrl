"""Saved form drafts contain only explicit non-secret address syntax, never a connection."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from local_profile_metadata import Entry, Book, ProfileStore, MetadataError, RouteDraft, decode


class SavedProfileDraftTests(unittest.TestCase):
    def test_explicit_draft_roundtrip_and_legacy_label(self):
        route=RouteDraft.parse('NODE.Example.', '02222', '', '9')
        self.assertEqual(route.fields(), ('node.example.', '2222', '', '9'))
        old=Entry('0'*32,'Legacy',True)
        named=Entry('1'*32,'Лаборатория',False,route)
        with TemporaryDirectory() as tmp:
            store=ProfileStore(Path(tmp)/'yrl'/'profile-metadata.json')
            self.assertTrue(store.save(Book((old,))))
            self.assertEqual(json.loads(store.path.read_bytes())['version'],1)
            self.assertTrue(store.save(Book((old,named)),expected=Book((old,))))
            self.assertEqual(store.load(),Book((old,named)))
            obj=json.loads(store.path.read_bytes())
            self.assertEqual(obj['version'],2)
            self.assertIsNone(obj['entries'][0]['route'])
            self.assertEqual(set(obj['entries'][1]['route']),{'host','tcp','udp','spa'})
            self.assertNotIn('node.example.',repr(named))
            self.assertEqual(store.path.stat().st_mode & 0o777,0o600)
            self.assertTrue(store.save(Book((old,)),expected=Book((old,named))))
            self.assertEqual(store.load(),Book((old,)))
    def test_windows_ipv6_book_roundtrip(self):
        spellings = (
            ('::ffff:192.0.2.1', '::ffff:c000:201'),
            ('::192.0.2.1', '::c000:201'),
            ('::ffff:0:192.0.2.1', '::ffff:0:c000:201'),
            ('2001:db8::5efe:192.0.2.1', '2001:db8::5efe:c000:201'),
            ('1::2:0:5efe:0.0.0.0', '1::2:0:5efe:0:0'),
            ('::ffff:0:1', '::ffff:0:1'),
            ('2001:db8::1:0:0:1', '2001:db8::1:0:0:1'),
        )
        with TemporaryDirectory() as tmp:
            store = ProfileStore(Path(tmp) / 'book.json')
            obj = {'version': 3, 'entries': [
                {'id': f'{i:032x}', 'name': 'Профиль 🧪', 'favorite': True,
                 'route': {'host': legacy, 'tcp': 2222, 'udp': None, 'spa': 9}}
                for i, (legacy, _) in enumerate(spellings)
            ], 'history': [{'profile_id': '0' * 32, 'time': 1700000000000}]}
            raw = json.dumps(obj).encode()
            store.path.write_bytes(raw)
            store.path.chmod(0o600)
            book = store.load()
            self.assertEqual(store.path.read_bytes(), raw)
            self.assertEqual([e.route.host for e in book.entries], [host for _, host in spellings])
            self.assertTrue(store.save(book, expected=book))
            for row, (_, host) in zip(obj['entries'], spellings):
                row['route']['host'] = host
            self.assertEqual(json.loads(store.path.read_bytes()), obj)
            for invalid in ('::FFFF:192.0.2.1', '::ffff:192.000.2.1',
                            '[::ffff:192.0.2.1]', '::ffff:192.0.2.1%eth0',
                            '2001:db8::192.0.2.1', '::ffff:0.0.0.1'):
                obj['entries'][0]['route']['host'] = invalid
                with self.subTest(host=invalid), self.assertRaises(MetadataError):
                    decode(json.dumps(obj).encode())

    def test_invalid_drafts_refused(self):
        for fields in [('https://node.example','2222','',''),('node.example','0','',''),('node.example','2222','false',''),('node.example','2222','','65536')]:
            with self.subTest(fields=fields),self.assertRaises(MetadataError):RouteDraft.parse(*fields)
        for values in [('node.example',True,None,None),('node.example',2222,0,None),('NODE.example',2222,None,None),('',2222,None,None)]:
            with self.subTest(values=values),self.assertRaises(MetadataError):RouteDraft(*values)
    def test_unknown_or_secret_fields_refused(self):
        obj={'version':2,'entries':[{'id':'0'*32,'name':'Label','favorite':False,'route':{'host':'node.example','tcp':2222,'udp':None,'spa':None}}]}
        self.assertEqual(decode(json.dumps(obj).encode()).entries[0].route,RouteDraft('node.example',2222,None,None))
        for field in ('password','account','identity','gatekeeper','executor','private_key'):
            obj['entries'][0]['route'][field]='synthetic'
            with self.subTest(field=field),self.assertRaises(MetadataError):decode(json.dumps(obj).encode())
            del obj['entries'][0]['route'][field]
        obj['version']=1
        with self.assertRaises(MetadataError):decode(json.dumps(obj).encode())

if __name__=='__main__':unittest.main()
