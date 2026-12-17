#!/usr/bin/env python3
"""Bounded canonical CP0 format prototype, not YRL production parser."""
import hashlib,json,tempfile
from pathlib import Path
STATE='YRL-ACTIVATION-1'
FENCE='YRL-ADMISSION-FENCE-1'
T='0123456789abcdef0123456789abcdef'
H='a'*64
KEYS={'allowed_start','audit_ready_seq','audit_tail_sha256','data_format','epoch','ledger_sha256','max_release','metadata_expiry','phase','seq','serving','source','target','time_floor','transaction_id','trust_sha256'}
FKEYS={'base_seq','epoch','generation','mode','transaction_id'}
def canon(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def enc(magic,obj):
 b=canon(obj)
 assert len(b)<=4096
 return magic.encode()+b'\n'+str(len(b)).encode()+b'\n'+hashlib.sha256(b).hexdigest().encode()+b'\n'+b+b'\n'
def pairs(p):
 d={}
 for k,v in p:
  if k in d:raise ValueError('duplicate key')
  d[k]=v
 return d
def dec(data,magic):
 if len(data)>4200 or not data.startswith(magic.encode()+b'\n'):raise ValueError('size/magic')
 x=data[len(magic)+1:].split(b'\n',2)
 if len(x)!=3:raise ValueError('header')
 n,digest,tail=x
 if not n.isdigit() or (len(n)>1 and n.startswith(b'0')) or int(n)>4096:raise ValueError('length')
 if len(tail)!=int(n)+1 or tail[-1:]!=b'\n':raise ValueError('truncated/extra')
 body=tail[:-1]
 if len(digest)!=64 or hashlib.sha256(body).hexdigest().encode()!=digest:raise ValueError('digest')
 obj=json.loads(body,object_pairs_hook=pairs)
 if canon(obj)!=body:raise ValueError('noncanonical')
 if set(obj)!=(KEYS if magic==STATE else FKEYS):raise ValueError('field set')
 if magic==STATE:
  if obj['phase']!='SERVING' or not isinstance(obj['seq'],int) or obj['seq']<1 or obj['serving'] is None:raise ValueError('state semantic')
 else:
  if obj['mode'] not in ('OPEN','CLOSED'):raise ValueError('fence semantic')
 return obj
def verdict(root):
 try:
  f=dec((root/'fence').read_bytes(),FENCE)
  if f['mode']!='OPEN':return 'CLOSED'
  s0=dec((root/'state.0').read_bytes(),STATE)
  s1=dec((root/'state.1').read_bytes(),STATE)
  if abs(s0['seq']-s1['seq'])!=1:return 'CLOSED'
  state=max((s0,s1),key=lambda x:x['seq'])
  if state['epoch']!=f['epoch'] or state['serving']!=f['generation'] or state['seq']!=f['base_seq'] or state['transaction_id']!=f['transaction_id']:return 'CLOSED'
  return 'SERVING'
 except (ValueError,OSError,UnicodeError,TypeError,KeyError,json.JSONDecodeError):return 'CLOSED'
def state(seq):return {'allowed_start':{'manifest_sha256':H,'number':1},'audit_ready_seq':None,'audit_tail_sha256':None,'data_format':1,'epoch':1,'ledger_sha256':H,'max_release':1,'metadata_expiry':0,'phase':'SERVING','seq':seq,'serving':{'manifest_sha256':H,'number':1},'source':None,'target':None,'time_floor':0,'transaction_id':None,'trust_sha256':H}
def fence():return {'base_seq':2,'epoch':1,'generation':{'manifest_sha256':H,'number':1},'mode':'OPEN','transaction_id':None}
with tempfile.TemporaryDirectory(prefix='cp0-state-') as name:
 r=Path(name)
 def reset():
  (r/'state.0').write_bytes(enc(STATE,state(2)))
  (r/'state.1').write_bytes(enc(STATE,state(1)))
  (r/'fence').write_bytes(enc(FENCE,fence()))
 cases={}
 reset();cases['valid_pair']=verdict(r)
 reset();(r/'state.0').write_bytes((r/'state.0').read_bytes()[:-2]);cases['truncated_latest']=verdict(r)
 reset();(r/'fence').unlink();cases['missing_fence']=verdict(r)
 reset();(r/'state.1').write_bytes(enc(STATE,state(2)));cases['same_seq_conflict']=verdict(r)
 reset();(r/'fence').write_bytes(enc(FENCE,{**fence(),'base_seq':1}));cases['stale_fence']=verdict(r)
 reset();(r/'fence').write_bytes(enc(FENCE,{**fence(),'mode':'CLOSED','transaction_id':T}));cases['closed_fence']=verdict(r)
 reset();b=(r/'state.0').read_bytes();(r/'state.0').write_bytes(b.replace(b'YRL-ACTIVATION-1',b'YRL-ACTIVATION-2',1));cases['unknown_schema']=verdict(r)
 reset();(r/'state.0').write_bytes(b'X'*4201);cases['oversize']=verdict(r)
 reset();(r/'state.0').write_bytes(enc(STATE,state(2)).replace(b'"seq":2',b'"seq":2,"seq":2'));cases['duplicate_key']=verdict(r)
 print(json.dumps({'status':'PASS' if cases['valid_pair']=='SERVING' and all(v=='CLOSED' for k,v in cases.items() if k!='valid_pair') else 'FAIL','cases':cases,'whole_state_root_rollback':'NOT DETECTED by this format; R4'},indent=2))
