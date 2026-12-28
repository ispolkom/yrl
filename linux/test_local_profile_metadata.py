"""Synthetic presentation metadata only; no connection or real config."""
import json
import fcntl
import os
from unittest.mock import patch
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from local_profile_metadata import Entry, Book, ProfileStore, MetadataError, decode


class LocalProfileMetadataTests(unittest.TestCase):
    def setUp(self):
        temporary=TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.path=self.root/'yrl'/'profile-metadata.json';self.store=ProfileStore(self.path)

    def test_roundtrip_named_favorites_only(self):
        a=Entry('0'*32,'Лаборатория',True);b=Entry('1'*32,'Desktop',False)
        book=Book((a,b));self.assertTrue(self.store.save(book));self.assertEqual(self.store.load(),book)
        obj=json.loads(self.path.read_bytes());self.assertEqual(set(obj),{'version','entries'})
        self.assertEqual(set(obj['entries'][0]),{'id','name','favorite'})
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.assertEqual(book.favorites(),(a,))

    def test_visible_search_and_favorites_do_not_modify_book(self):
        a=Entry('0'*32,'Лаборатория',True);b=Entry('1'*32,'Cafe\u0301',False);c=Entry('2'*32,'Desktop',False)
        book=Book((b,c,a));self.assertEqual(book.visible(),(a,b,c))
        self.assertEqual(book.visible('ЛАБ',True),(a,));self.assertEqual(book.visible('CAFÉ'),(b,))
        self.assertEqual(book.visible('desktop',True),());self.assertEqual(book.entries,(b,c,a))
        self.assertFalse(self.path.exists())

    def test_duplicate_and_invalid_values_rejected(self):
        for args in [('x'*32,'name',True),('0'*32,'',False),('0'*32,'bad\nname',False),('0'*32,'name',1)]:
            with self.subTest(args=args),self.assertRaises(MetadataError):Entry(*args)
        a=Entry('0'*32,'Name',True)
        with self.assertRaises(MetadataError):Book((a,a))

    def test_unknown_fields_refused_not_silently_discarded(self):
        raw=b'{"version":1,"entries":[{"id":"00000000000000000000000000000000","name":"test","favorite":true,"password":"synthetic"}]}'
        with self.assertRaises(MetadataError):decode(raw)
        self.path.parent.mkdir();self.path.write_bytes(raw);self.path.chmod(0o600)
        with self.assertRaises(MetadataError):self.store.load()
        self.assertEqual(self.path.read_bytes(),raw)

    def test_missing_data_does_not_create_directory(self):
        self.assertEqual(self.store.load(),Book());self.assertFalse(self.path.parent.exists())

    def test_symlink_and_insecure_mode_refused(self):
        self.path.parent.mkdir();other=self.root/'other';other.write_bytes(b'preserve');self.path.symlink_to(other)
        with self.assertRaises(MetadataError):self.store.load()
        with self.assertRaises(MetadataError):self.store.save(Book())
        self.assertEqual(other.read_bytes(),b'preserve');self.path.unlink();self.path.write_bytes(b'{"version":1,"entries":[]}');self.path.chmod(0o644)
        with self.assertRaises(MetadataError):self.store.load()
        with self.assertRaises(MetadataError):self.store.save(Book())

    def test_expected_state_and_parallel_lock(self):
        a=Book((Entry('0'*32,'A'),));b=Book((Entry('1'*32,'B'),))
        self.assertTrue(self.store.save(a,expected=Book()))
        with self.assertRaises(MetadataError):self.store.save(b,expected=Book())
        with (self.path.parent/'.profile-metadata.lock').open('rb') as guard:
            fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(MetadataError):self.store.save(b,expected=a)
        self.assertEqual(self.store.load(),a)
        self.assertTrue(self.store.save(b,expected=a))

    def test_failed_publication_preserves_previous(self):
        a=Book((Entry('0'*32,'A'),));self.store.save(a)
        with patch('local_profile_metadata.os.replace',side_effect=OSError('synthetic')):
            with self.assertRaises(MetadataError):self.store.save(Book(),expected=a)
        self.assertEqual(self.store.load(),a)
        self.assertFalse(any(f.name.startswith('.yrl-profile-') for f in self.path.parent.iterdir()))

    def test_post_publish_sync_reported_separately(self):
        a=Book((Entry('0'*32,'A'),));real=os.fsync;calls=0
        def sync(fd):
            nonlocal calls
            calls+=1
            if calls==2:raise OSError('synthetic directory sync')
            real(fd)
        with patch('local_profile_metadata.os.fsync',side_effect=sync):self.assertFalse(self.store.save(a,expected=Book()))
        self.assertEqual(self.store.load(),a)

if __name__=='__main__':unittest.main()
