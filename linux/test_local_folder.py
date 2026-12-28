"""Explicit synthetic local folder creation; no network or user files."""
from pathlib import Path
import tempfile
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
import threading
from unittest.mock import patch

from local_catalog import read_local_catalog
from local_folder import change_local_entry, create_local_folder, FolderError, FolderExists

class FolderTests(unittest.TestCase):
    def setUp(self):
        scope=tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.root=Path(scope.name)
        self.parent=self.root/'parent'
        self.parent.mkdir()
        self.snapshot=read_local_catalog(os.fsencode(self.parent))

    def test_create_unicode_one_child(self):
        result=create_local_folder(self.snapshot,'Яна 😀')
        self.assertEqual(result.status,'created')
        self.assertTrue((self.parent/'Яна 😀').is_dir())
        self.assertEqual(list(self.parent.iterdir()),[self.parent/'Яна 😀'])

    def test_move_conflict_rename_and_delete_only_the_selected_entry(self):
        source = self.parent / 'Яна.txt'
        source.write_bytes(b'original')
        destination = self.root / 'archive'
        destination.mkdir()
        occupied = destination / source.name
        occupied.write_bytes(b'preserve')
        left, right = map(lambda path: read_local_catalog(os.fsencode(path)), (self.parent, destination))
        self.assertEqual(change_local_entry(left, left.entries[0], right).status, 'exists')
        self.assertEqual(occupied.read_bytes(), b'preserve')
        self.assertEqual(change_local_entry(left, left.entries[0], right, 'Копия.txt').status, 'changed')
        self.assertFalse(source.exists())
        right = read_local_catalog(os.fsencode(destination))
        moved = next(row for row in right.entries if row.name == 'Копия.txt')
        self.assertEqual(change_local_entry(right, moved, right, 'Новое имя.txt').status, 'changed')
        right = read_local_catalog(os.fsencode(destination))
        moved = next(row for row in right.entries if row.name == 'Новое имя.txt')
        self.assertEqual((destination / moved.name).read_bytes(), b'original')
        self.assertEqual(change_local_entry(right, moved).status, 'changed')
        self.assertEqual(list(destination.iterdir()), [occupied])

    def test_delete_nonempty_directory_restores_its_original_name(self):
        folder = self.parent / 'folder'
        folder.mkdir()
        (folder / 'important').write_bytes(b'keep')
        snapshot = read_local_catalog(os.fsencode(self.parent))
        self.assertEqual(change_local_entry(snapshot, snapshot.entries[0]).status, 'refused')
        self.assertEqual((folder / 'important').read_bytes(), b'keep')
        self.assertEqual(list(self.parent.iterdir()), [folder])

    def test_no_replace_file_directory_or_link(self):
        (self.parent/'file').write_bytes(b'original')
        (self.parent/'dir').mkdir()
        (self.parent/'link').symlink_to('file')
        for name in ('file','dir','link'):
            with self.subTest(name=name), self.assertRaises(FolderExists):
                create_local_folder(self.snapshot,name)
        self.assertEqual((self.parent/'file').read_bytes(),b'original')
        self.assertTrue((self.parent/'link').is_symlink())

    def test_invalid_name_never_mutates(self):
        for name in ('','.', '..','x/y','\\','/absolute','\x00','\n','a\u202e','a'*256,' ','a\u2028b'):
            with self.subTest(name=repr(name)),self.assertRaises(FolderError):
                create_local_folder(self.snapshot,name)
        self.assertEqual(list(self.parent.iterdir()),[])

    def test_changed_parent_refuses(self):
        self.parent.rename(self.root/'old')
        self.parent.mkdir()
        with self.assertRaises(FolderError):
            create_local_folder(self.snapshot,'new')
        self.assertEqual(list(self.parent.iterdir()),[])
        self.assertEqual(list((self.root/'old').iterdir()),[])

    def test_parent_link_refuses(self):
        self.parent.rename(self.root/'old')
        self.parent.symlink_to(self.root/'old')
        with self.assertRaises(FolderError):
            create_local_folder(self.snapshot,'new')
        self.assertEqual(list((self.root/'old').iterdir()),[])

    def test_same_name_concurrent_one_winner(self):
        barrier=threading.Barrier(2)
        def run():
            barrier.wait(timeout=5)
            try:return create_local_folder(self.snapshot,'new').status
            except FolderExists:return 'exists'
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(run) for _ in range(2)]
            self.assertEqual(sorted(job.result(timeout=10) for job in jobs),['created','exists'])
        self.assertEqual(list(self.parent.iterdir()),[self.parent/'new'])

    def test_durability_uncertain_retains_folder_no_retry(self):
        with patch('local_folder.os.fsync',side_effect=OSError('synthetic')):
            result=create_local_folder(self.snapshot,'new')
        self.assertEqual(result.status,'unconfirmed')
        self.assertTrue((self.parent/'new').is_dir())
        with self.assertRaises(FolderExists):
            create_local_folder(self.snapshot,'new')

if __name__=='__main__':unittest.main()
