"""Synthetic ZIPs only; no extraction or real evidence reads."""
import hashlib
from pathlib import Path
import stat
import tempfile
import unittest
import warnings
import zipfile
from verify_review_archive import verify, ArchiveError


def digest(data):return hashlib.sha256(data).hexdigest()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.path=Path(temp.name)/'synthetic.zip'

    def make(self, files=None, manifest=None):
        files={'a.txt':b'alpha','dir/Яна name.txt':b'beta'} if files is None else files
        if manifest is None:manifest=''.join(f'{digest(data)}  {name}\n' for name,data in files.items()).encode()
        with zipfile.ZipFile(self.path,'w',zipfile.ZIP_STORED) as z:
            for name,data in files.items():z.writestr(name,data)
            z.writestr('SHA256SUMS',manifest)

    def test_exact_members_and_crc(self):
        self.make();result=verify(self.path,digest(self.path.read_bytes()));self.assertEqual(result['checked'],2);self.assertEqual(result['crc'],'OK');self.assertIn('FILE_INTEGRITY_ONLY',result['scope'])
    def test_wrong_archive_hash(self):
        self.make()
        with self.assertRaises(ArchiveError):verify(self.path,'0'*64)
    def test_wrong_member_hash(self):
        self.make({'a':b'file'},b'0'*64+b'  a\n')
        with self.assertRaises(ArchiveError):verify(self.path)
    def test_missing_and_extra_manifest_members(self):
        for manifest in (f'{digest(b"alpha")}  a\n',f'{digest(b"alpha")}  a\n{digest(b"beta")}  b\n{digest(b"extra")}  c\n'):
            self.make({'a':b'alpha','b':b'beta'},manifest.encode())
            with self.assertRaises(ArchiveError):verify(self.path)
    def test_duplicate_zip_member(self):
        self.make()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore');
            with zipfile.ZipFile(self.path,'a') as z:z.writestr('a.txt',b'other')
        with self.assertRaises(ArchiveError):verify(self.path)
    def test_duplicate_manifest_entry(self):
        line=f'{digest(b"x")}  a\n';self.make({'a':b'x'},(line+line).encode())
        with self.assertRaises(ArchiveError):verify(self.path)
    def test_unsafe_member_names(self):
        for name in ('../outside','/absolute','a/../outside','C:/drive','a\\bad','a//b'):
            self.make({name:b'x'})
            with self.subTest(name=name),self.assertRaises(ArchiveError):verify(self.path)
    def test_symbolic_link_member(self):
        self.make({'a':b'x'})
        with zipfile.ZipFile(self.path,'a') as z:
            i=zipfile.ZipInfo('link');i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(i,b'a')
        with self.assertRaises(ArchiveError):verify(self.path)
    def test_corrupted_crc(self):
        self.make({'a':b'UNIQUE_CONTENT_1234'});raw=self.path.read_bytes();self.path.write_bytes(raw.replace(b'UNIQUE_CONTENT_1234',b'UNIQUE_CONTENT_4321',1))
        with self.assertRaises(ArchiveError):verify(self.path)
    def test_bounds_checked_before_decompression(self):
        self.make({'a':b'x'*50})
        with self.assertRaises(ArchiveError):verify(self.path,max_uncompressed=49)
        with self.assertRaises(ArchiveError):verify(self.path,max_members=1)
    def test_single_active_policy_refuses_nested_active_manifest(self):
        for name in ('history/SHA256SUMS','history/sha256sums','sha256sums'):
            with self.subTest(name=name):
                self.make({'current.txt':b'current',name:b'historical'})
                self.assertEqual(verify(self.path)['checked'],2)
                with self.assertRaises(ArchiveError):
                    verify(self.path,single_active_manifest=True)

    def test_single_active_policy_accepts_explicit_historical_manifest(self):
        self.make({'current.txt':b'current','history/HISTORICAL-SHA256SUMS':b'old'})
        result=verify(self.path,single_active_manifest=True)
        self.assertEqual(result['checked'],2)
        self.assertEqual(result['manifest_policy'],'SINGLE_ACTIVE_ROOT')

    def test_directory_entry_allowed_and_not_counted(self):
        self.make({'dir/a':b'x'})
        with zipfile.ZipFile(self.path,'a') as z:z.writestr('dir/',b'')
        self.assertEqual(verify(self.path)['checked'],1)


if __name__=='__main__':unittest.main()
