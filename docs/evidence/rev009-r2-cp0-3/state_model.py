"""Isolated CP0.3 candidate, with synthetic external evidence."""
import hashlib
import json
from pathlib import Path
import re

STATE='YRL-ACTIVATION-3'
FENCE='YRL-ADMISSION-FENCE-1'
U64=2**64-1
HEX64=re.compile(r'[0-9a-f]{64}\Z');HEX32=re.compile(r'[0-9a-f]{32}\Z')
PHASES={'SERVING','PREPARED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING','RECOVERY_REQUIRED'}
SK={'allowed_start','audit_floor_seq','audit_floor_sha256','ack','resume_phase','rollback_sha256','rollback_closed_seq','data_format','epoch','ledger_sha256','max_release','metadata_expiry','outcome','phase','seq','serving','source','target','time_floor','transaction_id','trust_sha256'}
FK={'base_seq','epoch','generation','mode','transaction_id'}
class Invalid(ValueError):pass

def need(ok,why):
 if not ok:raise Invalid(why)
def uint(x,low=0):need(type(x) is int and low<=x<=U64,'u64')
def digest(x):need(type(x) is str and HEX64.fullmatch(x) is not None,'digest')
def tx(x,nullable=False):need((x is None and nullable) or (type(x) is str and HEX32.fullmatch(x) is not None),'transaction_id')
def gen(x,nullable=False):
 if x is None:need(nullable,'generation null');return
 need(type(x) is dict and set(x)=={'manifest_sha256','number'},'generation fields')
 digest(x['manifest_sha256']);uint(x['number'],1)
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def enc(magic,x):
 b=canon(x);need(len(b)<=4096,'payload size')
 return magic.encode()+b'\n'+str(len(b)).encode()+b'\n'+hashlib.sha256(b).hexdigest().encode()+b'\n'+b+b'\n'
def pairs(ps):
 d={}
 for k,v in ps:need(k not in d,'duplicate key');d[k]=v
 return d
def dec(blob,magic):
 need(type(blob) is bytes and len(blob)<=4200 and blob.startswith(magic.encode()+b'\n'),'envelope header')
 parts=blob[len(magic)+1:].split(b'\n',2);need(len(parts)==3,'envelope fields')
 n,sha,tail=parts
 need(re.fullmatch(rb'(0|[1-9][0-9]*)',n) is not None and int(n)<=4096,'length')
 need(len(tail)==int(n)+1 and tail.endswith(b'\n'),'payload length')
 body=tail[:-1];need(re.fullmatch(rb'[0-9a-f]{64}',sha) is not None and hashlib.sha256(body).hexdigest().encode()==sha,'checksum')
 try:
  obj=json.loads(body,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Invalid('constant')))
  need(canon(obj)==body,'canonical bytes')
 except (ValueError,TypeError,UnicodeError,OverflowError) as e:raise Invalid(str(e)) from e
 validators = {STATE: validate_state, FENCE: validate_fence, EVIDENCE: validate_evidence}
 validators[magic](obj)
 return obj


EVIDENCE = 'YRL-LAB-WITNESS-1'
CHAIN = ('PREPARED', 'CLOSED', 'OLD_STOPPED', 'AUDIT_H', 'STARTING', 'READY', 'COMMITTING')
PROGRESS = dict(zip(CHAIN, CHAIN[1:] + ('SERVING',)))

def sha(obj):
    return hashlib.sha256(canon(obj)).hexdigest()

def validate_ack(ack):
    need(type(ack) is dict and set(ack) == {'kind', 'transaction_id', 'state_seq',
         'audit_seq', 'digest', 'generation', 'epoch', 'state_sha256'}, 'ACK fields')
    need(ack['kind'] == 'audit_ready', 'ACK kind')
    uint(ack['state_seq'], 1)
    uint(ack['audit_seq'], 1)
    uint(ack['epoch'], 1)
    tx(ack['transaction_id'])
    gen(ack['generation'])
    digest(ack['digest'])
    digest(ack['state_sha256'])

def validate_state(state):
    need(type(state) is dict and set(state) == SK, 'state fields')
    for key in ('seq', 'epoch', 'max_release', 'data_format'):
        uint(state[key], 1)
    for key in ('time_floor', 'metadata_expiry', 'audit_floor_seq'):
        uint(state[key])
    for key in ('ledger_sha256', 'trust_sha256'):
        digest(state[key])
    floor = state['audit_floor_seq']
    need((floor == 0) == (state['audit_floor_sha256'] is None), 'floor pair')
    if floor:
        digest(state['audit_floor_sha256'])
    for key in ('source', 'target', 'serving', 'allowed_start'):
        gen(state[key], True)
    phase, resume, outcome = (state[k] for k in ('phase', 'resume_phase', 'outcome'))
    need(type(phase) is str and phase in PHASES, 'phase')
    need(resume in CHAIN if phase == 'RECOVERY_REQUIRED' else resume is None, 'checkpoint')
    effective = resume if resume is not None else phase
    ack = state['ack']
    rollback = state['rollback_sha256']
    origin = state['rollback_closed_seq']
    if outcome == 'rollback':
        uint(origin, 1)
        need(origin < state['seq'], 'rollback origin age')
    else:
        need(origin is None, 'unexpected rollback origin')
    transaction = state['transaction_id']
    source, target = state['source'], state['target']
    serving, allowed = state['serving'], state['allowed_start']
    if outcome == 'bootstrap':
        need(phase == 'SERVING' and transaction is None and source is None and target is None,
             'bootstrap')
        need(serving is not None and allowed == serving and ack is None and rollback is None,
             'bootstrap shape')
    else:
        tx(transaction)
        need(source is not None and target is not None and source['number'] < target['number'],
             'generation ordering')
        need(source['number'] <= state['max_release'], 'source floor')
        if phase == 'SERVING':
            need(outcome in ('forward', 'rollback'), 'serving outcome')
            selected = target if outcome == 'forward' else source
            need(serving == allowed == selected, 'serving generation')
            if outcome == 'rollback':
                digest(rollback)
        else:
            need(outcome == 'pending' and serving is None, 'pending outcome')
            need(allowed == (None if effective in CHAIN[:2] else target), 'start permission')
        need((ack is not None) == (effective in CHAIN[3:] or outcome == 'forward'), 'ACK phase')
        need((rollback is not None) == (outcome == 'rollback'), 'rollback phase')
        if ack is not None:
            validate_ack(ack)
            need(ack['transaction_id'] == transaction and ack['generation'] == target
                 and ack['epoch'] == state['epoch'] + (outcome != 'forward')
                 and ack['state_seq'] <= state['seq'] and ack['audit_seq'] <= floor,
                 'ACK binding')
            if ack['audit_seq'] == floor:
                need(ack['digest'] == state['audit_floor_sha256'], 'ACK floor digest')
    if serving is not None:
        need(serving['number'] <= state['max_release'], 'serving floor')

def validate_fence(fence):
    need(type(fence) is dict and set(fence) == FK, 'fence fields')
    uint(fence['base_seq'], 1)
    uint(fence['epoch'], 1)
    gen(fence['generation'])
    need(fence['mode'] in ('OPEN', 'CLOSED'), 'fence mode')
    tx(fence['transaction_id'], fence['mode'] == 'OPEN')

def rollback_claim(closed):
    return {'transaction_id': closed['transaction_id'], 'source': closed['source'],
            'target': closed['target'], 'epoch': closed['epoch'], 'closed_seq': closed['seq'],
            'ledger_sha256': closed['ledger_sha256'], 'trust_sha256': closed['trust_sha256']}

def validate_evidence(obj):
    need(type(obj) is dict and set(obj) == {'rollback', 'audit'}, 'evidence fields')
    need(type(obj['audit']) is list and type(obj['rollback']) is list, 'evidence lists')
    seen = set()
    for entry in obj['audit']:
        validate_ack(entry)
        need(entry['audit_seq'] not in seen, 'ambiguity in journal sequence')
        seen.add(entry['audit_seq'])
    transactions = set()
    for claim in obj['rollback']:
        need(type(claim) is dict and set(claim) == {'transaction_id', 'source', 'target',
             'epoch', 'closed_seq', 'ledger_sha256', 'trust_sha256'}, 'rollback fields')
        tx(claim['transaction_id'])
        need(claim['transaction_id'] not in transactions, 'ambiguous rollback authorizations')
        transactions.add(claim['transaction_id'])
        gen(claim['source'])
        gen(claim['target'])
        uint(claim['epoch'], 1)
        uint(claim['closed_seq'], 1)
        digest(claim['ledger_sha256'])
        digest(claim['trust_sha256'])

def verify_history(state, evidence):
    floor = state['audit_floor_seq']
    if floor:
        need(any(row['audit_seq'] == floor and row['digest'] == state['audit_floor_sha256']
                 for row in evidence['audit']), 'Audit floor history')
    if state['ack'] is not None:
        need(state['ack'] in evidence['audit'], 'historical ACK')
    if state['outcome'] == 'rollback':
        candidates = [claim for claim in evidence['rollback']
                      if sha(claim) == state['rollback_sha256']]
        need(len(candidates) == 1, 'rollback authorization missing or ambiguous')
        claim = candidates[0]
        need(claim['closed_seq'] == state['rollback_closed_seq'], 'rollback authorization age')
        for field in ('transaction_id', 'source', 'target', 'epoch', 'ledger_sha256', 'trust_sha256'):
            need(claim[field] == state[field], 'rollback authorization binding')
        return claim
    return None

def pair(old, new, evidence):
    validate_state(old)
    validate_state(new)
    validate_evidence(evidence)
    need(new['seq'] == old['seq'] + 1, 'sequence')
    verify_history(old, evidence)
    authorization = verify_history(new, evidence)
    before, after = old['phase'], new['phase']
    changes = {key for key in SK if old[key] != new[key]}
    permitted = {'seq', 'phase'}
    if before == after == 'SERVING':
        pass  # All outcomes permit a checkpoint copy with identical decision bytes.
    elif before == 'SERVING' and after == 'PREPARED':
        permitted |= {'transaction_id', 'source', 'target', 'serving', 'allowed_start',
                      'outcome', 'ack', 'rollback_sha256', 'rollback_closed_seq', 'ledger_sha256',
                      'time_floor', 'metadata_expiry'}
        need(new['transaction_id'] != old['transaction_id'] and new['source'] == old['serving'],
             'new transaction')
        need(new['target']['number'] > old['max_release'], 'release floor')
    elif before == 'CLOSED' and after == 'SERVING':
        permitted |= {'outcome', 'serving', 'allowed_start', 'rollback_sha256', 'rollback_closed_seq'}
        need(new['outcome'] == 'rollback' and authorization == rollback_claim(old),
             'rollback authorization does not match CLOSED')
    elif after == 'RECOVERY_REQUIRED':
        permitted.add('resume_phase')
        need(new['resume_phase'] == (old['resume_phase'] if before == after else before),
             'recovery origin')
    elif before == 'RECOVERY_REQUIRED':
        permitted.add('resume_phase')
        need(after == old['resume_phase'], 'resume exact checkpoint')
    else:
        need(PROGRESS.get(before) == after, 'phase edge')
        permitted |= {'audit_floor_seq', 'audit_floor_sha256'}
        if after == 'OLD_STOPPED':
            permitted.add('allowed_start')
        elif after == 'AUDIT_H':
            permitted.add('ack')
            need(new['ack']['state_seq'] == new['seq']
                 and new['ack']['audit_seq'] > old['audit_floor_seq']
                 and new['ack']['state_sha256'] == sha({k:v for k,v in new.items() if k != 'ack'}),
                 'new ready ACK')
        elif after == 'SERVING':
            permitted |= {'epoch', 'max_release', 'ledger_sha256', 'outcome', 'serving'}
            need(new['outcome'] == 'forward' and new['epoch'] == old['epoch'] + 1
                 and new['max_release'] == new['target']['number'], 'forward decision')
    need(not changes - permitted, 'unexpected field changes: ' + ','.join(sorted(changes-permitted)))
    for field in ('max_release', 'time_floor', 'metadata_expiry', 'audit_floor_seq'):
        need(new[field] >= old[field], 'monotonic floor ' + field)
    if new['audit_floor_seq'] == old['audit_floor_seq']:
        need(new['audit_floor_sha256'] == old['audit_floor_sha256'], 'stable floor digest')

def read(path, magic):
    with path.open('rb') as stream:
        return dec(stream.read(4201), magic)

def verdict(root: Path, expected_ledger, expected_trust, expected_floor):
    try:
        witness = read(root / 'witness', EVIDENCE)
        fence = read(root / 'fence', FENCE)
        slots = [read(root / f'state.{i}', STATE) for i in range(2)]
        for i, state in enumerate(slots):
            need(state['seq'] % 2 == i, 'slot parity')
        old, new = sorted(slots, key=lambda state: state['seq'])
        pair(old, new, witness)
        need(new['phase'] == 'SERVING' and fence == {
            'base_seq': new['seq'], 'epoch': new['epoch'], 'generation': new['serving'],
            'mode': 'OPEN', 'transaction_id': new['transaction_id']}, 'fence mismatch')
        need((new['ledger_sha256'], new['trust_sha256']) == (expected_ledger, expected_trust),
             'external ledger/trust mismatch')
        need((new['audit_floor_seq'], new['audit_floor_sha256']) == expected_floor,
             'external Audit floor mismatch')
        return 'SERVING'
    except (ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError):
        return 'CLOSED'
