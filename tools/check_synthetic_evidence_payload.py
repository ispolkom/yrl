#!/usr/bin/env python3
"""Verify explicitly named synthetic report artifacts; never infer or promote acceptance."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

MAX_MANIFEST = 1024 * 1024
MAX_FILES = 64
MAX_ARTIFACT = 128 * 1024 * 1024
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,159}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
SENSITIVE = re.compile(r'(?:^|[._-])(?:secret|private|password|token|key|keys|credentials)(?:$|[._-])|\.(?:pem|key|p12|pfx|kdbx|jks|gpg|env)$', re.I)


def approved_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value) or value in {'.','..','SHA256SUMS'} or SENSITIVE.search(value):
        raise ValueError('unsupported or sensitive artifact name')
    return value


def parse_manifest(data, allow):
    """Strict plain SHA-256 manifest, direct children, exact explicit allowlist."""
    if not 1<=len(allow)<=MAX_FILES or len(set(allow)) != len(allow):
        raise ValueError('nonempty distinct explicit allowlist required')
    approved = {approved_name(name) for name in allow}
    if not data or len(data)>MAX_MANIFEST or not data.endswith(b'\n'):
        raise ValueError('invalid manifest bounds or framing')
    result = {}
    for line in data[:-1].decode('ascii').split('\n'):
        # No shell escaping, binary-marker ambiguity, absolute or nested paths.
        if len(line)<67 or line[64:66]!='  ' or not DIGEST.fullmatch(line[:64]):
            raise ValueError('invalid checksum record')
        name=approved_name(line[66:])
        if name in result: raise ValueError('duplicate checksum record')
        result[name]=line[:64]
    if set(result)!=approved: raise ValueError('manifest and explicit allowlist differ')
    return result


def identity(st):
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink


def read_exact(dir_fd, name, maximum, retain=False):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dir_fd)
    try:
        before=os.fstat(fd)
        # A hardlink is not a uniquely owned synthetic artifact. Do not read it.
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=maximum:
            raise ValueError('not a bounded unique regular artifact')
        digest=hashlib.sha256(); remaining=before.st_size; saved=bytearray() if retain else None
        while remaining:
            chunk=os.read(fd,min(65536,remaining))
            if not chunk: raise ValueError('artifact changed during read')
            digest.update(chunk);remaining-=len(chunk)
            if saved is not None:saved.extend(chunk)
        if os.read(fd,1):raise ValueError('artifact changed during read')
        after=os.fstat(fd);current=os.stat(name,dir_fd=dir_fd,follow_symlinks=False)
        if identity(before)!=identity(after) or identity(after)!=identity(current):
            raise ValueError('artifact changed or replaced during read')
        # Caller holds the descriptor until the final directory-entry checks;
        # otherwise immediate inode reuse after unlink can hide replacement.
        return digest.hexdigest(), bytes(saved) if saved is not None else None, identity(after), fd
    except BaseException:
        os.close(fd)
        raise


def verify(root, manifest_sha, allow):
    if not isinstance(manifest_sha,str) or not DIGEST.fullmatch(manifest_sha):raise ValueError('expected manifest digest is not canonical')
    # Validate the user-supplied list before opening any artifacts or manifest.
    if not 1<=len(allow)<=MAX_FILES or len(set(allow))!=len(allow):raise ValueError('nonempty distinct explicit allowlist required')
    for name in allow:approved_name(name)
    directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    held=[]
    try:
        root_before=os.fstat(directory)
        got, data, manifest_id, manifest_fd=read_exact(directory,'SHA256SUMS',MAX_MANIFEST,True)
        held.append(manifest_fd)
        if got!=manifest_sha:raise ValueError('manifest does not match independently supplied digest')
        records=parse_manifest(data,allow);checks={};observations={}
        for name,expected in records.items():
            try:
                observed,_,file_id,file_fd=read_exact(directory,name,MAX_ARTIFACT)
                held.append(file_fd)
                observations[name]=file_id
                checks[name]='MATCH' if observed==expected else 'MISMATCH'
            except FileNotFoundError:checks[name]='MISSING'
            except (OSError,ValueError):checks[name]='UNREADABLE_OR_REFUSED'
        # Close the check interval without following replacement links.
        for name,observed_id in observations.items():
            try:
                if identity(os.stat(name,dir_fd=directory,follow_symlinks=False))!=observed_id:checks[name]='CHANGED'
            except OSError:checks[name]='CHANGED'
        if identity(os.stat('SHA256SUMS',dir_fd=directory,follow_symlinks=False))!=manifest_id:raise ValueError('manifest changed during artifact checks')
        root_after=os.stat(root,follow_symlinks=False)
        if (root_before.st_dev,root_before.st_ino)!=(root_after.st_dev,root_after.st_ino):raise ValueError('report directory replaced')
        return {'scope':'SYNTHETIC_PAYLOAD_INTEGRITY_ONLY; no installed or independent acceptance claim','manifest_sha256':got,'checks':checks,'all_exact_artifacts_match':all(value=='MATCH' for value in checks.values())}
    finally:
        for fd in reversed(held):os.close(fd)
        os.close(directory)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True);p.add_argument('--manifest-sha256',required=True);p.add_argument('--allow',action='append',required=True,help='exact reviewed synthetic file basename; repeat for each entry')
    args=p.parse_args()
    try: result=verify(args.root,args.manifest_sha256,args.allow)
    except (OSError,ValueError,TypeError) as exc:
        # Do not echo paths or arbitrary manifest data.
        print('ERROR: manifest or report directory failed bounded verification',file=sys.stderr);return 2
    print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if result['all_exact_artifacts_match'] else 1

if __name__=='__main__':sys.exit(main())
