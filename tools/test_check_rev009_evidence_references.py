"""Synthetic manifests only: referenced files deliberately absent."""
import copy
import hashlib
import os
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest
from check_rev009_status_delta import IDS
from check_rev009_evidence_references import verify,validate,parse_index,check_manifest

STATUS='| Requirement | Previous → current |\n|---|---|\n'+'\n'.join(f'| {key} | LAB_ONLY → LAB_ONLY |' for key in IDS)

class EvidenceReferencesTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.primary=self.root/'primary';self.backup=self.root/'backup'
        self.primary.mkdir();self.backup.mkdir()
        for root in (self.primary,self.backup): (root/'report.example').mkdir()
        self.data=b'0'*64+b'  unvisited-artificial-entry\n'
        for root in (self.primary,self.backup): (root/'report.example'/'SHA256SUMS').write_bytes(self.data)
        ref={'directory':'report.example','sha256':hashlib.sha256(self.data).hexdigest()}
        self.index={'schema':1,'scope':'Manifest-reference continuity only; no artifact content verification, installed acceptance or status promotion.','artifacts':{'a':{'primary':dict(ref),'secondary':dict(ref),'relation':'IDENTICAL','source_sha':None,'scope':'LAB','limitation':'Synthetic, not acceptance'}},'rows':{k:{'references':['a'],'missing':'Installed evidence needed'} for k in IDS}}
    def run_verify(self,backup=True):
        return verify(self.index,STATUS,self.primary,self.backup if backup else None)
    def test_exact_pins_without_reading_entries(self):
        result=self.run_verify();self.assertTrue(result['all_requested_references_match']);self.assertTrue(result['full_secondary_manifest_coverage']);self.assertEqual(len(result['rows']),17);self.assertEqual(result['status_counts']['ПРОВЕРЕНО ЛАБОРАТОРНО'],17)
    def test_explicit_split_backup_roots_without_repinning(self):
        other=self.root/'second';other.mkdir()
        report=self.backup/'report.example';report.rename(other/'report.example')
        result=verify(self.index,STATUS,self.primary,[self.backup,other])
        self.assertTrue(result['all_requested_references_match'])
        self.assertEqual(result['secondary_counts'],{'MATCH':1})
        self.assertEqual(result['artifacts']['a']['secondary_root_statuses'],['MISSING','MATCH'])
        self.assertEqual(result['status_counts']['ПРОВЕРЕНО ЛАБОРАТОРНО'],17)

    def test_conflicting_duplicate_manifest_not_hidden_by_match(self):
        other=self.root/'second';other.mkdir();(other/'report.example').mkdir()
        (other/'report.example'/'SHA256SUMS').write_bytes(b'different')
        result=verify(self.index,STATUS,self.primary,[self.backup,other])
        self.assertFalse(result['all_requested_references_match'])
        self.assertEqual(result['secondary_counts'],{'CONFLICT':1})
        self.assertEqual(result['artifacts']['a']['secondary_root_statuses'],['MATCH','MISMATCH'])

    def test_duplicate_root_alias_is_not_independent(self):
        with self.assertRaises(ValueError):
            verify(self.index,STATUS,self.primary,[self.backup,self.backup])

    def test_no_backup_not_full_coverage(self):
        result=self.run_verify(False);self.assertTrue(result['all_requested_references_match']);self.assertFalse(result['full_secondary_manifest_coverage']);self.assertEqual(result['secondary_counts'],{'NOT_CHECKED':1})
    def test_unlisted_backup_not_full_coverage(self):
        a=self.index['artifacts']['a'];a['secondary']=None;a['relation']='PRIMARY_ONLY';result=self.run_verify();self.assertTrue(result['all_requested_references_match']);self.assertFalse(result['full_secondary_manifest_coverage']);self.assertEqual(result['secondary_counts'],{'UNLISTED':1})
    def test_different_pins_are_individually_checked(self):
        data=b'1'*64+b'  location-specific-artificial-log\n';(self.backup/'report.example'/'SHA256SUMS').write_bytes(data);a=self.index['artifacts']['a'];a['secondary']['sha256']=hashlib.sha256(data).hexdigest();a['relation']='LOCATION_SPECIFIC_LOG';self.assertTrue(self.run_verify()['all_requested_references_match'])
    def test_mismatch_and_missing(self):
        (self.primary/'report.example'/'SHA256SUMS').write_bytes(b'different');(self.backup/'report.example'/'SHA256SUMS').unlink();result=self.run_verify();self.assertFalse(result['all_requested_references_match']);self.assertEqual(result['primary_counts'],{'MISMATCH':1});self.assertEqual(result['secondary_counts'],{'MISSING':1})
    def test_no_unsafe_directory(self):
        for name in ('../other','/tmp','a/b','..'):
            with self.subTest(name=name):
                index=copy.deepcopy(self.index);index['artifacts']['a']['primary']['directory']=name
                with self.assertRaises(ValueError):validate(index)
    def test_symlink_manifest_not_followed(self):
        p=self.primary/'report.example'/'SHA256SUMS';p.unlink();p.symlink_to(self.backup/'report.example'/'SHA256SUMS');self.assertFalse(self.run_verify()['all_requested_references_match'])
    def test_symlink_directory_not_followed(self):
        p=self.primary/'report.example';(p/'SHA256SUMS').unlink();p.rmdir();p.symlink_to(self.backup/'report.example',target_is_directory=True);self.assertFalse(self.run_verify()['all_requested_references_match'])
    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(ValueError):
            parse_index('{"rows":{"CP4-AUDIT":{},"CP4-AUDIT":{}}}')

    def test_incomplete_mapping_rejected(self):
        del self.index['rows']['CP4-AUDIT']
        with self.assertRaises(ValueError):validate(self.index)
    def test_bad_reference_and_relation_rejected(self):
        for refs in (['a','a'],['unknown'],[]):
            with self.subTest(refs=refs):
                index=copy.deepcopy(self.index);index['rows']['CP4-AUDIT']['references']=refs
                with self.assertRaises(ValueError):validate(index)
        self.index['artifacts']['a']['relation']='PRIMARY_ONLY'
        with self.assertRaises(ValueError):validate(self.index)

    def test_strict_schema_and_scope(self):
        for change in ({'schema':True},{'scope':'independent acceptance'}, {'extra':'unknown'}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                index=copy.deepcopy(self.index);index.update(change);validate(index)

    def test_replaced_manifest_path_not_reported_match(self):
        report=self.primary/'report.example';manifest=report/'SHA256SUMS';real=os.read;changed=False
        def read(fd,count):
            nonlocal changed
            data=real(fd,count)
            if data and not changed:
                changed=True;manifest.rename(report/'old-manifest');manifest.write_bytes(b'changed')
            return data
        with patch('check_rev009_evidence_references.os.read',side_effect=read):
            self.assertEqual(check_manifest(self.primary,self.index['artifacts']['a']['primary']),'CHANGED_DURING_READ')
        self.assertEqual((report/'old-manifest').read_bytes(),self.data)

    def test_replaced_report_directory_not_reported_match(self):
        report=self.primary/'report.example';real=os.read;changed=False
        def read(fd,count):
            nonlocal changed
            data=real(fd,count)
            if data and not changed:
                changed=True;report.rename(self.primary/'old-report');report.mkdir();(report/'SHA256SUMS').write_bytes(b'changed')
            return data
        with patch('check_rev009_evidence_references.os.read',side_effect=read):
            self.assertEqual(check_manifest(self.primary,self.index['artifacts']['a']['primary']),'CHANGED_DURING_READ')
        self.assertEqual((self.primary/'old-report'/'SHA256SUMS').read_bytes(),self.data)

    def test_hardlinked_manifest_is_not_read(self):
        p=self.primary/'report.example'/'SHA256SUMS';outside=self.root/'outside';outside.write_bytes(self.data);p.unlink();os.link(outside,p)
        with patch('check_rev009_evidence_references.os.read',side_effect=AssertionError('must not read hardlink')):
            self.assertEqual(check_manifest(self.primary,self.index['artifacts']['a']['primary']),'INVALID_FILE')
        self.assertEqual(outside.read_bytes(),self.data)

if __name__=='__main__':unittest.main()
