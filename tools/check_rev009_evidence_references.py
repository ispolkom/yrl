#!/usr/bin/env python3
"""Verify pinned report-manifest references; never inspect listed artifact files."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from check_rev009_status_delta import IDS, summarize, tables

SCOPES = {'ARCHIVE_ONLY', 'COMPONENT_INSTALLED', 'LAB', 'HISTORICAL_INSTALLED', 'SOURCE', 'LOCAL_UI'}
MAX_MANIFEST = 16 * 1024 * 1024
INDEX_SCOPE = "Manifest-reference continuity only; no artifact content verification, installed acceptance or status promotion."
SAFE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,159}\Z')
HEX64 = re.compile(r'[a-f0-9]{64}\Z')
HEX40 = re.compile(r'[a-f0-9]{40}\Z')


def parse_index(text):
    def distinct_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate index key')
            value[key] = item
        return value
    return json.loads(text, object_pairs_hook=distinct_pairs)


def _reference(value):
    if not isinstance(value, dict) or set(value) != {'directory', 'sha256'}:
        raise ValueError('invalid manifest reference')
    name, digest = value['directory'], value['sha256']
    if not isinstance(name, str) or not SAFE_NAME.fullmatch(name) or name in ('.', '..'):
        raise ValueError('reference must name a direct report directory')
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise ValueError('invalid manifest SHA-256')
    return value


def validate(index):
    if (type(index) is not dict or set(index) != {'schema','scope','artifacts','rows'} or
            type(index.get('schema')) is not int or index['schema']!=1 or index['scope']!=INDEX_SCOPE):
        raise ValueError('invalid evidence reference schema or scope')
    artifacts, rows = index.get('artifacts'), index.get('rows')
    if not isinstance(artifacts, dict) or not artifacts or not isinstance(rows, dict) or set(rows) != set(IDS):
        raise ValueError('index must contain exactly the 17 requirement IDs and artifacts')
    for key, a in artifacts.items():
        if not isinstance(key, str) or not SAFE_NAME.fullmatch(key) or not isinstance(a, dict):
            raise ValueError('invalid artifact ID or record')
        if set(a) != {'primary','secondary','relation','source_sha','scope','limitation'}:
            raise ValueError('invalid artifact fields')
        primary = _reference(a['primary'])
        secondary = None if a['secondary'] is None else _reference(a['secondary'])
        relation = a['relation']
        if secondary is None:
            if relation != 'PRIMARY_ONLY': raise ValueError('missing secondary relation')
        elif relation != ('IDENTICAL' if primary['sha256'] == secondary['sha256'] else 'LOCATION_SPECIFIC_LOG'):
            raise ValueError('inconsistent manifest relation')
        sha = a['source_sha']
        if sha is not None and (not isinstance(sha, str) or not HEX40.fullmatch(sha)):
            raise ValueError('invalid source SHA')
        if not isinstance(a['scope'], str) or a['scope'] not in SCOPES or not isinstance(a['limitation'], str) or not a['limitation'].strip():
            raise ValueError('missing evidence scope or limitation')
    used = set()
    for row in rows.values():
        if not isinstance(row, dict) or set(row) != {'references','missing'}:
            raise ValueError('invalid row fields')
        refs = row['references']
        if not isinstance(refs, list) or not refs or any(not isinstance(x,str) or x not in artifacts for x in refs) or len(set(refs)) != len(refs):
            raise ValueError('missing, duplicate or unknown artifact reference')
        if not isinstance(row['missing'], str) or not row['missing'].strip():
            raise ValueError('missing explicit acceptance gap')
        used.update(refs)
    if used != set(artifacts): raise ValueError('unreferenced artifact')
    return artifacts, rows


def check_manifest(root, ref):
    """Only a fixed basename in a direct child; never walk manifest entries."""
    ref = _reference(ref)
    root_fd = dir_fd = file_fd = None
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root_fd = os.open(root, flags)
        dir_fd = os.open(ref['directory'], flags, dir_fd=root_fd)
        root_before=os.fstat(root_fd);dir_before=os.fstat(dir_fd)
        file_fd = os.open('SHA256SUMS', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0 < before.st_size <= MAX_MANIFEST:
            return 'INVALID_FILE'
        digest = hashlib.sha256(); remaining = before.st_size
        while remaining:
            chunk = os.read(file_fd, min(65536, remaining))
            if not chunk: return 'CHANGED_DURING_READ'
            digest.update(chunk); remaining -= len(chunk)
        if os.read(file_fd,1): return 'CHANGED_DURING_READ'
        after = os.fstat(file_fd)
        def identity(info):return info.st_dev,info.st_ino
        def stamp(info):return (*identity(info),info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink)
        if stamp(before)!=stamp(after):return 'CHANGED_DURING_READ'
        # A stable open FD is not sufficient if its original name or parent
        # was replaced while verification was in progress. Reconcile all
        # three opened identities without following any new links.
        try:
            named_root=os.stat(root,follow_symlinks=False)
            named_dir=os.stat(ref['directory'],dir_fd=root_fd,follow_symlinks=False)
            named_file=os.stat('SHA256SUMS',dir_fd=dir_fd,follow_symlinks=False)
        except OSError:return 'CHANGED_DURING_READ'
        if (not stat.S_ISDIR(named_root.st_mode) or not stat.S_ISDIR(named_dir.st_mode) or
                not stat.S_ISREG(named_file.st_mode) or identity(named_root)!=identity(root_before) or
                identity(named_dir)!=identity(dir_before) or stamp(named_file)!=stamp(after)):
            return 'CHANGED_DURING_READ'
        return 'MATCH' if digest.hexdigest()==ref['sha256'] else 'MISMATCH'
    except FileNotFoundError:
        return 'MISSING'
    except OSError:
        return 'UNREADABLE_OR_UNSUPPORTED'
    finally:
        for fd in (file_fd,dir_fd,root_fd):
            if fd is not None: os.close(fd)


def explicit_backup_roots(value):
    if value is None:
        return ()
    roots=tuple(value) if isinstance(value,(list,tuple)) else (value,)
    if not roots:
        raise ValueError('explicit backup roots cannot be empty')
    if len(roots)>1:
        identities=set()
        for root in roots:
            info=os.stat(root,follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError('backup root must be a real directory')
            identity=(info.st_dev,info.st_ino)
            if identity in identities:
                raise ValueError('duplicate backup root identity')
            identities.add(identity)
    return roots


def check_backup_roots(roots, ref):
    # Absence in another explicitly nominated root is expected for a split
    # inventory. A conflicting or unreadable duplicate is never hidden by a
    # matching copy; this is reference continuity, not physical independence.
    statuses=[check_manifest(root,ref) for root in roots]
    present=set(statuses)-{'MISSING'}
    if not present:
        overall='MISSING'
    elif len(present)==1:
        overall=next(iter(present))
    else:
        overall='CONFLICT'
    return overall,statuses


def verify(index, status_text, reports_root, backup_root=None):
    artifacts, rows = validate(index)
    summary = summarize(status_text)  # includes historical continuity
    latest = tables(status_text)[-1]
    roots=explicit_backup_roots(backup_root)
    checks = {}
    for key,a in artifacts.items():
        primary = check_manifest(reports_root,a['primary'])
        secondary_statuses=[]
        if a['secondary'] is None:
            secondary='UNLISTED'
        elif not roots:
            secondary='NOT_CHECKED'
        else:
            secondary,secondary_statuses=check_backup_roots(roots,a['secondary'])
        checks[key] = {'primary':primary,'secondary':secondary,'secondary_root_statuses':secondary_statuses,'relation':a['relation'], 'scope':a['scope'],'source_sha':a['source_sha'],'limitation':a['limitation']}
    requested_ok = all(c['primary']=='MATCH' and c['secondary'] in ('MATCH','UNLISTED','NOT_CHECKED') for c in checks.values())
    return {
        'scope':'MANIFEST_REFERENCE_INTEGRITY_ONLY; manifest contents and listed artifact files not independently verified; no acceptance promotion',
        'all_requested_references_match':requested_ok,
        'primary_counts':dict(Counter(c['primary'] for c in checks.values())),
        'secondary_counts':dict(Counter(c['secondary'] for c in checks.values())),
        'full_secondary_manifest_coverage':all(c['secondary']=='MATCH' for c in checks.values()),
        'status_counts':summary['counts'], 'status_changes':summary['changes'],
        'artifacts':checks,
        'rows':[{ 'id':key,'status':latest[key][1],'references':rows[key]['references'],'missing':rows[key]['missing']} for key in IDS],
    }


def main():
    docs=Path(__file__).resolve().parents[1]/'docs'
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--index',type=Path,default=docs/'REV009_EVIDENCE_REFERENCES.json')
    parser.add_argument('--status',type=Path,default=docs/'EXPERT012_REV009_STATUS_DELTA.md')
    parser.add_argument('--reports-root',type=Path,required=True)
    parser.add_argument('--backup-root',type=Path,action='append',help='Approved direct backup root; repeat for split backup locations')
    args=parser.parse_args()
    try:
        result=verify(parse_index(args.index.read_text(encoding='utf-8')), args.status.read_text(encoding='utf-8'),args.reports_root,args.backup_root)
    except (OSError,ValueError,TypeError) as exc:
        print(f'ERROR: {exc}',file=sys.stderr);return 2
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result['all_requested_references_match'] else 1

if __name__=='__main__':
    sys.exit(main())
