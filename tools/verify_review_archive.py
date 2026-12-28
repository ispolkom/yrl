#!/usr/bin/env python3
"""Read-only CRC and complete SHA256SUMS verification of a supplied ZIP."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

MAX_MEMBERS=4096
MAX_UNCOMPRESSED=512*1024*1024
MAX_MANIFEST=1024*1024
CHUNK=1024*1024
LINE=re.compile(r'([0-9a-f]{64})  (.+)\Z')


class ArchiveError(ValueError):
    """Fixed verification failure; no extracted payload or private content."""


def _name(value,directory=False):
    if directory and value.endswith('/'):value=value[:-1]
    if not value or value.startswith('/') or '\\' in value or ':' in value or any(ord(c)<32 or ord(c)==127 for c in value):raise ArchiveError('unsafe member name')
    if any(part in ('','.','..') for part in value.split('/')):raise ArchiveError('unsafe member name')
    return value


def _digest(stream):
    h=hashlib.sha256()
    for block in iter(lambda:stream.read(CHUNK),b''):h.update(block)
    return h.hexdigest()


def verify(path,expected=None,*,max_members=MAX_MEMBERS,max_uncompressed=MAX_UNCOMPRESSED,single_active_manifest=False):
    if expected is not None and not re.fullmatch('[0-9a-fA-F]{64}',expected):raise ArchiveError('invalid expected archive digest')
    try:
        with Path(path).open('rb') as raw:
            before=raw.seek(0,2)
            if before>MAX_UNCOMPRESSED:raise ArchiveError('archive exceeds input bound')
            raw.seek(0);archive_sha=_digest(raw)
            if expected is not None and archive_sha!=expected.lower():raise ArchiveError('archive digest mismatch')
            raw.seek(0)
            with zipfile.ZipFile(raw) as z:
                entries=z.infolist()
                if len(entries)>max_members or sum(i.file_size for i in entries)>max_uncompressed:raise ArchiveError('archive exceeds verification bounds')
                files={};seen=set()
                for info in entries:
                    name=_name(info.filename,info.is_dir())
                    if name in seen:raise ArchiveError('duplicate archive member')
                    seen.add(name)
                    mode=info.external_attr>>16
                    if info.flag_bits&1 or (info.create_system==3 and stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR)):raise ArchiveError('unsupported member type')
                    if info.is_dir():
                        if info.file_size!=0 or (info.create_system==3 and stat.S_IFMT(mode) not in (0,stat.S_IFDIR)):raise ArchiveError('invalid directory member')
                        with z.open(info) as f:_digest(f)
                    else:
                        if info.create_system==3 and stat.S_IFMT(mode)==stat.S_IFDIR:raise ArchiveError('invalid file member')
                        files[name]=info
                if single_active_manifest and any(name != 'SHA256SUMS' and name.rsplit('/',1)[-1].casefold() == 'sha256sums' for name in files):
                    raise ArchiveError('additional active manifest name; identify historical manifests explicitly')
                manifest=files.pop('SHA256SUMS',None)
                if manifest is None or manifest.file_size>MAX_MANIFEST or not files:raise ArchiveError('manifest missing or exceeds bound')
                with z.open(manifest) as f:lines=f.read(MAX_MANIFEST+1).decode('utf-8').splitlines()
                listed={}
                for line in lines:
                    match=LINE.fullmatch(line)
                    if not match:raise ArchiveError('invalid manifest line')
                    name=_name(match[2])
                    if name in listed:raise ArchiveError('duplicate manifest entry')
                    listed[name]=match[1]
                if listed.keys()!=files.keys():raise ArchiveError('manifest does not exactly cover archive files')
                for name,info in files.items():
                    with z.open(info) as f:actual=_digest(f)
                    if actual!=listed[name]:raise ArchiveError('member checksum mismatch')
            raw.seek(0)
            if _digest(raw)!=archive_sha:raise ArchiveError('archive changed during verification')
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,NotImplementedError) as error:
        if isinstance(error,ArchiveError):raise
        raise ArchiveError('archive unreadable or damaged') from None
    return {'scope':'FILE_INTEGRITY_ONLY; not source correctness, test validity or independent acceptance',
            'archive_sha256':archive_sha,'crc':'OK','checked':len(files),'manifest_entries':len(listed),
            'manifest_policy':'SINGLE_ACTIVE_ROOT' if single_active_manifest else 'ROOT_COVERAGE_ONLY'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path);parser.add_argument('--expected-sha256')
    parser.add_argument('--single-active-manifest',action='store_true',help='Require SHA256SUMS only at archive root; historical copies must be explicitly named.')
    args=parser.parse_args()
    try:print(json.dumps(verify(args.archive,args.expected_sha256,single_active_manifest=args.single_active_manifest),indent=2));return 0
    except ArchiveError as error:print(f'ERROR: {error}',file=sys.stderr);return 2


if __name__=='__main__':sys.exit(main())
