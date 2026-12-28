"""Only synthetic files; test strict independent manifest and payload boundaries."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from check_synthetic_evidence_payload import parse_manifest,verify,MAX_ARTIFACT

def sha(b):return hashlib.sha256(b).hexdigest()
class SyntheticEvidencePayloadTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)/'report';self.root.mkdir()
        self.names=['report.zip','archive-check.log'];self.original={'report.zip':b'fixture archive','archive-check.log':b'fixture log'}
        for n,b in self.original.items():(self.root/n).write_bytes(b)
        self.data=''.join(f'{sha(b)}  {n}\n' for n,b in self.original.items()).encode();self.pin=sha(self.data);(self.root/'SHA256SUMS').write_bytes(self.data)
    def verify(self):return verify(self.root,self.pin,self.names)
    def test_exact_pinned_payload(self):
        result=self.verify();self.assertTrue(result['all_exact_artifacts_match']);self.assertEqual(result['checks'],dict.fromkeys(self.names,'MATCH'))
    def test_changed_payload_refuses(self):
        (self.root/'report.zip').write_bytes(b'changed');self.assertEqual(self.verify()['checks']['report.zip'],'MISMATCH')
    def test_missing_payload_refuses(self):
        (self.root/'report.zip').unlink();self.assertEqual(self.verify()['checks']['report.zip'],'MISSING')
    def test_untrusted_manifest_before_payload_read(self):
        (self.root/'SHA256SUMS').write_bytes(b'wrong');from check_synthetic_evidence_payload import read_exact
        with patch('check_synthetic_evidence_payload.read_exact', wraps=read_exact) as read:
            with self.assertRaises(ValueError):self.verify()
            self.assertEqual(read.call_count,1)
    def test_allowlist_mismatch_before_payload_read(self):
        from check_synthetic_evidence_payload import read_exact
        with patch('check_synthetic_evidence_payload.read_exact', wraps=read_exact) as read:
            with self.assertRaises(ValueError):verify(self.root,self.pin,['report.zip'])
            self.assertEqual(read.call_count,1)
    def test_manifest_paths_and_sensitive_names(self):
        for name in ('/tmp/a','../a','a/b','a\\b','private.key','password.txt','SHA256SUMS'):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):parse_manifest(f'{"0"*64}  {name}\n'.encode(),[name])
    def test_duplicate_and_noncanonical_records(self):
        for data in (self.data+self.data, self.data.rstrip(b'\n'),self.data.replace(b'\n',b'\r\n'),self.data+b'\n',self.data.replace(b'  ',b' *',1),self.data.upper()):
            with self.subTest(data=data[:16]):
                with self.assertRaises(ValueError):parse_manifest(data,self.names)
    def test_symlink_refused(self):
        p=self.root/'report.zip';p.unlink();p.symlink_to(self.root/'archive-check.log');self.assertEqual(self.verify()['checks']['report.zip'],'UNREADABLE_OR_REFUSED')
    def test_hardlink_refused(self):
        p=self.root/'report.zip';p.unlink();os.link(self.root/'archive-check.log',p);r=self.verify();self.assertEqual(r['checks']['report.zip'],'UNREADABLE_OR_REFUSED');self.assertEqual(r['checks']['archive-check.log'],'UNREADABLE_OR_REFUSED')
    def test_fifo_refused_without_blocking(self):
        p=self.root/'report.zip';p.unlink();os.mkfifo(p);self.assertEqual(self.verify()['checks']['report.zip'],'UNREADABLE_OR_REFUSED')
    def test_size_bound(self):
        p=self.root/'report.zip';p.unlink();p.touch();os.truncate(p,MAX_ARTIFACT+1);self.assertEqual(self.verify()['checks']['report.zip'],'UNREADABLE_OR_REFUSED')
    def test_root_symlink_refused(self):
        alternate=self.root.parent/'alias';alternate.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):verify(alternate,self.pin,self.names)
    def test_replacement_during_read_detected(self):
        from check_synthetic_evidence_payload import read_exact
        def observe(fd,name,maximum,retain=False):
            result=read_exact(fd,name,maximum,retain)
            if name=='archive-check.log':
                p=self.root/'report.zip';p.unlink();p.write_bytes(self.original['report.zip'])
            return result
        with patch('check_synthetic_evidence_payload.read_exact',side_effect=observe):self.assertEqual(self.verify()['checks']['report.zip'],'CHANGED')

    def test_explicit_descriptor_bound(self):
        names=[f'fixture-{i}.log' for i in range(65)]
        with patch('check_synthetic_evidence_payload.os.open') as opened:
            with self.assertRaises(ValueError):verify(self.root,self.pin,names)
            opened.assert_not_called()
