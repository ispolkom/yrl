"""Private local profile metadata and explicitly saved address drafts.

Only presentation metadata and offline-validated host/ports are persisted.
Never stores pins, identity paths, passwords or accounts; never connects.
"""
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
import json
import fcntl
import os
from pathlib import Path
import re
import secrets
import stat
import unicodedata
from connection_profile import _host, _port, ProfileError

LIMIT=32
MAX_BYTES=64*1024

class MetadataError(ValueError):
    """Fixed local diagnostic, without values or file paths."""

def _stored_host(host):
    if type(host) is not str:
        raise MetadataError('invalid saved address')
    canonical = _host(host)
    if host == canonical:
        return canonical
    if ':' in canonical and '.' in host:
        # Match only spellings written by the historical .NET IPv6 formatter.
        packed = IPv6Address(canonical).packed
        head, tail = packed[:12], packed[12:]
        old_prefixes = (
            bytes(12),
            bytes(10) + b'\xff\xff',
            bytes(8) + b'\xff\xff\0\0',
        )
        if (head in old_prefixes and any(tail[:2])) or head.endswith(b'\0\0\x5e\xfe'):
            # Fill the two IPv4 groups so compression considers only the six IPv6 groups.
            full = IPv6Address(head + b'\xff' * 4).compressed
            prefix = full.rsplit(':', 2)[0] + ':'
            if host == prefix + str(IPv4Address(tail)):
                return canonical
    raise MetadataError('invalid saved address')

@dataclass(frozen=True)
class RouteDraft:
    host: str = field(repr=False)
    tcp: int
    udp: int | None
    spa: int | None
    def __post_init__(self):
        try:
            if type(self.host) is not str or _host(self.host) != self.host:
                raise MetadataError('invalid saved address')
            if type(self.tcp) is not int or not 1<=self.tcp<=65535:
                raise MetadataError('invalid saved port')
            if any(v is not None and (type(v) is not int or not 1<=v<=65535) for v in (self.udp,self.spa)):
                raise MetadataError('invalid saved port')
        except ProfileError:
            raise MetadataError('invalid saved address') from None
    @classmethod
    def parse(cls,host,tcp,udp,spa):
        try:return cls(_host(host),_port(tcp,'TCP'),_port(udp,'UDP',optional=True),_port(spa,'SPA',optional=True))
        except (ProfileError,AttributeError,TypeError):raise MetadataError('invalid saved address or ports') from None
    def fields(self):
        return self.host,str(self.tcp),'' if self.udp is None else str(self.udp),'' if self.spa is None else str(self.spa)
    def encoded(self):return {'host':self.host,'tcp':self.tcp,'udp':self.udp,'spa':self.spa}

@dataclass(frozen=True)
class Entry:
    id: str
    name: str
    favorite: bool=False
    route: RouteDraft | None=None
    def __post_init__(self):
        if (type(self.id) is not str or not re.fullmatch('[0-9a-f]{32}',self.id) or
                type(self.name) is not str or not 1<=len(self.name)<=64 or self.name.strip()!=self.name or
                any(unicodedata.category(c).startswith('C') for c in self.name) or type(self.favorite) is not bool or
                (self.route is not None and type(self.route) is not RouteDraft)):
            raise MetadataError('invalid profile metadata entry')

@dataclass(frozen=True)
class HistoryEntry:
    profile_id: str | None
    time: int
    def __post_init__(self):
        if ((self.profile_id is not None and (type(self.profile_id) is not str or not re.fullmatch('[0-9a-f]{32}',self.profile_id))) or
                type(self.time) is not int or not 1<=self.time<=253402300799999):
            raise MetadataError('invalid connection history')

@dataclass(frozen=True)
class Book:
    entries: tuple=()
    history: tuple=()
    def __post_init__(self):
        if (type(self.entries) is not tuple or len(self.entries)>LIMIT or
                any(type(e) is not Entry for e in self.entries) or
                len({e.id for e in self.entries})!=len(self.entries) or
                type(self.history) is not tuple or len(self.history)>LIMIT or any(type(e) is not HistoryEntry for e in self.history)):
            raise MetadataError('invalid profile metadata book')
    def with_entries(self,entries):return Book(tuple(entries),self.history)
    def with_history(self,events):return Book(self.entries,tuple(events))
    def record(self,profile_id,route,timestamp):
        # Only an explicitly applied, unchanged saved address is associated.
        ident=next((e.id for e in self.entries if e.id==profile_id and route is not None and e.route==route),None)
        return self.with_history((self.history+(HistoryEntry(ident,timestamp),))[-LIMIT:])
    def history_name(self,event):return next((e.name for e in self.entries if e.id==event.profile_id),None)
    def favorites(self):return tuple(e for e in self.entries if e.favorite)
    def visible(self,query='',favorites_only=False):
        key=unicodedata.normalize('NFC',query).casefold()
        return tuple(sorted((e for e in self.entries if (not favorites_only or e.favorite) and
                            key in unicodedata.normalize('NFC',e.name).casefold()),
                            key=lambda e:(not e.favorite,e.name.casefold(),e.id)))

def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise MetadataError('duplicate profile metadata field')
        result[key]=value
    return result

def decode(raw):
    if len(raw)>MAX_BYTES:raise MetadataError('profile metadata too large')
    try:
        obj=json.loads(raw,object_pairs_hook=_pairs)
        if type(obj) is not dict or type(obj.get('version')) is not int or obj['version'] not in (1,2,3):raise MetadataError('invalid profile metadata')
        version=obj['version'];entries=[];events=[]
        if set(obj)!=({'version','entries','history'} if version==3 else {'version','entries'}) or type(obj['entries']) is not list:raise MetadataError('invalid profile metadata')
        expected={'id','name','favorite'} if version==1 else {'id','name','favorite','route'}
        for e in obj['entries']:
            if type(e) is not dict or set(e)!=expected:raise MetadataError('invalid profile metadata')
            route=e.get('route')
            if route is not None:
                if type(route) is not dict or set(route)!={'host','tcp','udp','spa'}:raise MetadataError('invalid saved address')
                route=RouteDraft(_stored_host(route['host']), route['tcp'], route['udp'], route['spa'])
            entries.append(Entry(e['id'],e['name'],e['favorite'],route))
        if version==3:
            if type(obj['history']) is not list or len(obj['history'])>LIMIT:raise MetadataError('invalid connection history')
            for event in obj['history']:
                if type(event) is not dict or set(event)!={'profile_id','time'}:raise MetadataError('invalid connection history')
                events.append(HistoryEntry(**event))
        return Book(tuple(entries),tuple(events))
    except (UnicodeError,ValueError,TypeError):raise MetadataError('invalid profile metadata') from None

def _stamp(info):return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns

def _regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_mode&0o077:
        raise MetadataError('profile metadata unavailable')

class ProfileStore:
    """Explicit updates to a separate private, app-owned metadata file."""
    def __init__(self,path):self.path=Path(path)
    @classmethod
    def default(cls):
        root=os.environ.get('XDG_CONFIG_HOME','');root=Path(root) if root and Path(root).is_absolute() else Path.home()/'.config'
        return cls(root/'yrl'/'profile-metadata.json')
    def _parent(self,create=False):
        if create:self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        fd=os.open(self.path.parent,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY|os.O_CLOEXEC)
        info=os.fstat(fd)
        if info.st_uid!=os.geteuid() or info.st_mode&0o022:
            os.close(fd);raise MetadataError('profile metadata directory unavailable')
        return fd
    def _read(self,parent):
        try:fd=os.open(self.path.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        except FileNotFoundError:return None,Book()
        with os.fdopen(fd,'rb') as f:
            before=os.fstat(f.fileno());_regular(before)
            if before.st_size>MAX_BYTES:raise MetadataError('profile metadata too large')
            data=f.read(MAX_BYTES+1)
            if _stamp(os.fstat(f.fileno()))!=_stamp(before):raise MetadataError('profile metadata changed while reading')
        return _stamp(before),decode(data)
    def load(self):
        fd=None
        try:
            try:fd=self._parent()
            except FileNotFoundError:return Book()
            return self._read(fd)[1]
        except OSError:raise MetadataError('profile metadata unavailable') from None
        finally:
            if fd is not None:os.close(fd)
    def save(self,book,*,expected=None):
        """False means published but directory durability unconfirmed."""
        if not isinstance(book,Book):raise MetadataError('invalid profile metadata')
        version=3 if book.history else (2 if any(e.route is not None for e in book.entries) else 1)
        entries=[]
        for e in book.entries:
            row={'id':e.id,'name':e.name,'favorite':e.favorite}
            if version>=2:row['route']=None if e.route is None else e.route.encoded()
            entries.append(row)
        obj={'version':version,'entries':entries}
        if version==3:obj['history']=[{'profile_id':e.profile_id,'time':e.time} for e in book.history]
        raw=(json.dumps(obj,ensure_ascii=False)+'\n').encode('utf-8')
        if len(raw)>MAX_BYTES:raise MetadataError('profile metadata too large')
        parent=None;lock=None;stage=None;published=False
        try:
            parent=self._parent(True)
            lock=os.open('.profile-metadata.lock',os.O_RDWR|os.O_CREAT|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            _regular(os.fstat(lock));fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            before,old=self._read(parent)
            if expected is not None and old!=expected:raise MetadataError('profile metadata changed before saving')
            name='.yrl-profile-'+secrets.token_hex(16)
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent);stage=name
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            if self._read(parent)[0]!=before:raise MetadataError('profile metadata changed before saving')
            os.replace(stage,self.path.name,src_dir_fd=parent,dst_dir_fd=parent);stage=None;published=True;os.fsync(parent);return True
        except OSError:
            if published:return False
            raise MetadataError('profile metadata save unconfirmed') from None
        finally:
            try:
                if stage is not None:os.unlink(stage,dir_fd=parent)
            except OSError:raise MetadataError('profile metadata cleanup unconfirmed') from None
            finally:
                if lock is not None:os.close(lock)
                if parent is not None:os.close(parent)
