#!/usr/bin/env python3
"""CP0.1 isolated fail-closed model; no product parser or storage writes."""
import hashlib
import json
import re
from pathlib import Path

STATE = 'YRL-ACTIVATION-1'
FENCE = 'YRL-ADMISSION-FENCE-1'
U64 = 2**64 - 1
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
HEX32 = re.compile(r'[0-9a-f]{32}\Z')
SK = {'allowed_start','audit_ready_seq','audit_tail_sha256','data_format','epoch','ledger_sha256','max_release','metadata_expiry','phase','seq','serving','source','target','time_floor','transaction_id','trust_sha256'}
FK = {'base_seq','epoch','generation','mode','transaction_id'}
PHASES = ('SERVING','PREPARED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING','RECOVERY_REQUIRED')
NEXT = {'SERVING': {'SERVING','PREPARED'}, 'PREPARED': {'CLOSED','RECOVERY_REQUIRED'},
        'CLOSED': {'OLD_STOPPED','RECOVERY_REQUIRED'}, 'OLD_STOPPED': {'AUDIT_H','RECOVERY_REQUIRED'},
        'AUDIT_H': {'STARTING','RECOVERY_REQUIRED'}, 'STARTING': {'READY','RECOVERY_REQUIRED'},
        'READY': {'COMMITTING','RECOVERY_REQUIRED'}, 'COMMITTING': {'SERVING','RECOVERY_REQUIRED'},
        'RECOVERY_REQUIRED': {'RECOVERY_REQUIRED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING'}}

class Invalid(ValueError):
    pass

def require(ok, why):
    if not ok: raise Invalid(why)

def uint(v, minimum=0):
    require(type(v) is int and minimum <= v <= U64, 'u64')

def digest(v):
    require(type(v) is str and HEX64.fullmatch(v) is not None, 'digest')

def transaction(v, nullable=False):
    require((v is None and nullable) or (type(v) is str and HEX32.fullmatch(v) is not None), 'transaction_id')

def generation(v, nullable=False):
    if v is None:
        require(nullable, 'generation null')
        return
    require(type(v) is dict and set(v) == {'manifest_sha256','number'}, 'generation fields')
    digest(v['manifest_sha256']); uint(v['number'], 1)

def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def encode(magic, v):
    b = canonical(v)
    require(len(b) <= 4096, 'payload size')
    return magic.encode() + b'\n' + str(len(b)).encode() + b'\n' + hashlib.sha256(b).hexdigest().encode() + b'\n' + b + b'\n'

def pairs(p):
    d = {}
    for k,v in p:
        require(k not in d, 'duplicate key')
        d[k] = v
    return d

def decode(blob, magic):
    require(type(blob) is bytes and len(blob) <= 4200 and blob.startswith(magic.encode()+b'\n'), 'envelope header')
    bits = blob[len(magic)+1:].split(b'\n', 2)
    require(len(bits)==3, 'envelope fields')
    n, checksum, tail = bits
    require(re.fullmatch(rb'(0|[1-9][0-9]*)', n) is not None and int(n) <= 4096, 'length')
    require(len(tail) == int(n)+1 and tail.endswith(b'\n'), 'payload length')
    body = tail[:-1]
    require(re.fullmatch(rb'[0-9a-f]{64}', checksum) is not None and hashlib.sha256(body).hexdigest().encode()==checksum, 'checksum')
    try:
        obj = json.loads(body, object_pairs_hook=pairs, parse_constant=lambda x: (_ for _ in ()).throw(Invalid('constant')))
        require(canonical(obj)==body, 'canonical bytes')
    except (UnicodeError, ValueError, TypeError, OverflowError) as e:
        raise Invalid(str(e)) from e
    validate_state(obj) if magic == STATE else validate_fence(obj)
    return obj

def validate_state(s):
    require(type(s) is dict and set(s)==SK, 'state fields')
    for key in ('seq','epoch','max_release','time_floor','metadata_expiry','data_format'):
        uint(s[key], 1 if key in ('seq','epoch','max_release','data_format') else 0)
    for key in ('trust_sha256','ledger_sha256'): digest(s[key])
    require(type(s['phase']) is str and s['phase'] in PHASES, 'phase')
    for key in ('serving','source','target','allowed_start'): generation(s[key], nullable=True)
    transaction(s['transaction_id'], nullable=True)
    require((s['audit_ready_seq'] is None) == (s['audit_tail_sha256'] is None), 'audit nullable pair')
    if s['audit_ready_seq'] is not None:
        uint(s['audit_ready_seq'], 1); digest(s['audit_tail_sha256'])
    phase = s['phase']; source=s['source']; target=s['target']; serving=s['serving']; allowed=s['allowed_start']; t=s['transaction_id']
    if t is None:
        require(phase=='SERVING' and source is None and target is None and serving is not None and allowed==serving and s['audit_ready_seq'] is None, 'bootstrap combination')
    else:
        require(source is not None and target is not None and source != target, 'transition generations')
        if phase=='SERVING':
            require(serving==target and allowed==target and s['audit_ready_seq'] is not None, 'serving combination')
        else:
            require(serving is None, 'non-serving')
            if phase=='RECOVERY_REQUIRED':
                require(allowed is None or allowed==target, 'recovery allowed_start')
            else:
                require(allowed is None if phase in ('PREPARED','CLOSED') else allowed==target, 'allowed_start phase')
                require(s['audit_ready_seq'] is None if phase in ('PREPARED','CLOSED','OLD_STOPPED') else s['audit_ready_seq'] is not None, 'audit phase')
        require(source['number'] <= s['max_release'] and (target['number'] <= s['max_release'] if phase=='SERVING' else True), 'release floor')
    if serving is not None: require(serving['number'] <= s['max_release'], 'serving release floor')
    if allowed is not None: require(allowed['number'] <= s['max_release'] or allowed==target, 'allowed release floor')

def validate_fence(f):
    require(type(f) is dict and set(f)==FK, 'fence fields')
    uint(f['base_seq'],1); uint(f['epoch'],1); generation(f['generation'])
    require(type(f['mode']) is str and f['mode'] in ('OPEN','CLOSED'), 'fence mode')
    transaction(f['transaction_id'], nullable=f['mode']=='OPEN')

def validate_pair(older, newer):
    require(older['seq']+1==newer['seq'], 'sequence')
    require(newer['phase'] in NEXT[older['phase']], 'phase transition')
    for k in ('max_release','time_floor','metadata_expiry','data_format'):
        require(newer[k]>=older[k] if k!='data_format' else newer[k]==older[k], 'floor '+k)
    require(newer['epoch']>=older['epoch'] and newer['epoch']<=older['epoch']+1, 'epoch advance')
    if older['phase']=='SERVING' and newer['phase']=='PREPARED':
        require(older['serving']==newer['source'] and newer['epoch']==older['epoch'] and newer['transaction_id'] is not None, 'prepare edge')
    elif older['phase']=='COMMITTING' and newer['phase']=='SERVING':
        require(newer['epoch']==older['epoch']+1 and newer['serving']==older['target'], 'commit edge')
    else:
        require(newer['epoch']==older['epoch'], 'epoch stable')
        require(newer['transaction_id']==older['transaction_id'] and newer['source']==older['source'] and newer['target']==older['target'], 'transaction stable')
        if older['phase']=='SERVING': require(newer['serving']==older['serving'], 'serving stable')
    if older['audit_ready_seq'] is not None:
        require(newer['audit_ready_seq'] is not None and newer['audit_ready_seq']>=older['audit_ready_seq'], 'audit floor')
    if older['allowed_start'] is not None and older['phase'] not in ('SERVING',):
        require(newer['allowed_start']==older['allowed_start'], 'allowed_start floor')

def verdict(root: Path):
    try:
        f=decode((root/'fence').read_bytes(), FENCE)
        require(f['mode']=='OPEN', 'closed fence')
        s=[decode((root/f'state.{i}').read_bytes(), STATE) for i in (0,1)]
        for i,v in enumerate(s): require(v['seq']%2==i, 'slot parity')
        older,newer=sorted(s,key=lambda x:x['seq'])
        validate_pair(older,newer)
        require(newer['phase']=='SERVING' and newer['epoch']==f['epoch'] and newer['serving']==f['generation'] and newer['seq']==f['base_seq'] and newer['transaction_id']==f['transaction_id'], 'fence state binding')
        return 'SERVING'
    except (Invalid,OSError,UnicodeError,TypeError,KeyError,OverflowError,ValueError):
        return 'CLOSED'

def closed_binding(root: Path):
    """Recovery diagnostic only; CLOSED never grants a user permit."""
    try:
        f=decode((root/'fence').read_bytes(), FENCE)
        require(f['mode']=='CLOSED', 'not closed')
        s=[decode((root/f'state.{i}').read_bytes(), STATE) for i in (0,1)]
        for i,v in enumerate(s): require(v['seq']%2==i, 'slot parity')
        older,newer=sorted(s,key=lambda x:x['seq']);validate_pair(older,newer)
        require(newer['transaction_id']==f['transaction_id'] and newer['source']==f['generation'], 'closed T/source')
        require(f['base_seq']<=newer['seq'] and f['epoch']<=newer['epoch']<=f['epoch']+1, 'closed seq/epoch')
        return 'CONSISTENT_CLOSED'
    except (Invalid,OSError,UnicodeError,TypeError,KeyError,OverflowError,ValueError):
        return 'INCONSISTENT_CLOSED'
