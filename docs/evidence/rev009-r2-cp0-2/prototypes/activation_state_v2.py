#!/usr/bin/env python3
"""CP0.2 candidate state model. New magic avoids silently reinterpreting CP0.1 bytes."""
import hashlib
import json
from pathlib import Path
import re

STATE='YRL-ACTIVATION-2'
FENCE='YRL-ADMISSION-FENCE-1'
U64=2**64-1
HEX64=re.compile(r'[0-9a-f]{64}\Z');HEX32=re.compile(r'[0-9a-f]{32}\Z')
PHASES={'SERVING','PREPARED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING','RECOVERY_REQUIRED'}
SK={'allowed_start','audit_floor_seq','audit_floor_sha256','audit_ready_seq','audit_tail_sha256','data_format','epoch','ledger_sha256','max_release','metadata_expiry','outcome','phase','seq','serving','source','target','time_floor','transaction_id','trust_sha256'}
FK={'base_seq','epoch','generation','mode','transaction_id'}
EDGE={
 'SERVING':{'SERVING','PREPARED'},'PREPARED':{'CLOSED','RECOVERY_REQUIRED'},
 'CLOSED':{'OLD_STOPPED','RECOVERY_REQUIRED','SERVING'},
 'OLD_STOPPED':{'AUDIT_H','RECOVERY_REQUIRED'},'AUDIT_H':{'STARTING','RECOVERY_REQUIRED'},
 'STARTING':{'READY','RECOVERY_REQUIRED'},'READY':{'COMMITTING','RECOVERY_REQUIRED'},
 'COMMITTING':{'SERVING','RECOVERY_REQUIRED'},
 'RECOVERY_REQUIRED':{'RECOVERY_REQUIRED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING'},
}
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
 validate_state(obj) if magic==STATE else validate_fence(obj)
 return obj

def validate_state(s):
 need(type(s) is dict and set(s)==SK,'state fields')
 for k in ('seq','epoch','max_release','time_floor','metadata_expiry','data_format','audit_floor_seq'):
  uint(s[k],1 if k in ('seq','epoch','max_release','data_format') else 0)
 for k in ('ledger_sha256','trust_sha256'):digest(s[k])
 need((s['audit_floor_seq']==0)==(s['audit_floor_sha256'] is None),'audit floor pair')
 if s['audit_floor_sha256'] is not None:digest(s['audit_floor_sha256'])
 need((s['audit_ready_seq'] is None)==(s['audit_tail_sha256'] is None),'audit ACK pair')
 if s['audit_ready_seq'] is not None:
  uint(s['audit_ready_seq'],1);digest(s['audit_tail_sha256'])
  need(s['audit_ready_seq']<=s['audit_floor_seq'],'ACK above floor')
  if s['audit_ready_seq']==s['audit_floor_seq']:need(s['audit_tail_sha256']==s['audit_floor_sha256'],'ACK/floor digest mismatch')
 need(type(s['phase']) is str and s['phase'] in PHASES,'phase')
 need(type(s['outcome']) is str and s['outcome'] in ('bootstrap','pending','forward','rollback'),'outcome')
 for k in ('serving','source','target','allowed_start'):gen(s[k],True)
 tx(s['transaction_id'],True)
 p=s['phase'];t=s['transaction_id'];source=s['source'];target=s['target'];serving=s['serving'];allowed=s['allowed_start'];ack=s['audit_ready_seq']
 if t is None:
  need(p=='SERVING' and s['outcome']=='bootstrap' and source is None and target is None and serving is not None and allowed==serving and ack is None,'bootstrap')
 else:
  need(source is not None and target is not None and source!=target,'transaction generations')
  if p=='SERVING':
   need(s['outcome'] in ('forward','rollback'),'serving outcome')
   wanted=target if s['outcome']=='forward' else source
   need(serving==wanted and allowed==wanted,'serving generation')
   if s['outcome']=='forward':need(ack is not None,'forward ACK')
  else:
   need(s['outcome']=='pending' and serving is None,'pending phase')
   if p in ('PREPARED','CLOSED'):
    need(allowed is None and ack is None,'early phase')
   elif p=='RECOVERY_REQUIRED':need(allowed is None or allowed==target,'recovery allowed')
   else:
    need(allowed==target,'allowed target')
    if p=='OLD_STOPPED':need(ack is None,'old stopped ACK')
    else:need(ack is not None,'target ACK')
  need(source['number']<=s['max_release'],'source floor')
  if p=='SERVING':need(serving['number']<=s['max_release'],'serving floor')
 if serving is not None:need(serving['number']<=s['max_release'],'serving floor')

def validate_fence(f):
 need(type(f) is dict and set(f)==FK,'fence fields')
 uint(f['base_seq'],1);uint(f['epoch'],1);gen(f['generation'])
 need(type(f['mode']) is str and f['mode'] in ('OPEN','CLOSED'),'fence mode')
 tx(f['transaction_id'],f['mode']=='OPEN')

def pair(a,b,rollback_witness=False):
 """Adjacent durable states. Rollback requires an external proof, never inferred."""
 validate_state(a);validate_state(b)
 need(a['seq']+1==b['seq'],'seq adjacent')
 x,y=a['phase'],b['phase'];need(y in EDGE[x],'phase edge')
 for k in ('max_release','time_floor','metadata_expiry','audit_floor_seq'):
  need(b[k]>=a[k],k+' floor')
 need(b['data_format']==a['data_format'],'format stable')
 if b['audit_floor_seq']==a['audit_floor_seq']:need(b['audit_floor_sha256']==a['audit_floor_sha256'],'audit floor digest stable')
 if a['audit_ready_seq'] is not None and b['audit_ready_seq'] is not None and a['transaction_id']==b['transaction_id']:
  need(b['audit_ready_seq']>=a['audit_ready_seq'],'transaction ACK monotone')
 if x=='SERVING' and y=='PREPARED':
  need(a['serving']==b['source'] and b['epoch']==a['epoch'] and b['transaction_id']!=a['transaction_id'],'new transaction')
  need(b['outcome']=='pending' and b['audit_ready_seq'] is None,'reset transaction ACK')
  # Trust rotation and ledger intent require external verified inputs; this local model conservatively fixes trust.
  need(b['trust_sha256']==a['trust_sha256'],'trust continuity')
 elif x=='COMMITTING' and y=='SERVING':
  stable(a,b)
  need(b['outcome']=='forward' and b['serving']==a['target'] and b['allowed_start']==a['target'],'forward commit')
  need(b['epoch']==a['epoch']+1,'commit epoch')
  need(b['audit_ready_seq']==a['audit_ready_seq'] and b['audit_tail_sha256']==a['audit_tail_sha256'],'commit ACK continuity')
 elif x=='CLOSED' and y=='SERVING':
  stable(a,b)
  need(rollback_witness and b['outcome']=='rollback' and b['serving']==a['source'] and b['allowed_start']==a['source'],'rollback witness')
  need(b['epoch']==a['epoch'] and b['audit_ready_seq'] is None,'rollback epoch/ACK')
  need(b['ledger_sha256']==a['ledger_sha256'],'rollback ledger')
 else:
  stable(a,b)
  need(b['epoch']==a['epoch'],'epoch stable')
  need(b['ledger_sha256']==a['ledger_sha256'],'ledger stable')
  if a['allowed_start'] is not None:need(b['allowed_start']==a['allowed_start'],'allowed_start stable')
  if a['audit_ready_seq'] is not None:need(b['audit_ready_seq'] is not None,'ACK cannot vanish in transaction')

def stable(a,b):
 for k in ('transaction_id','source','target','trust_sha256'):
  need(b[k]==a[k],k+' continuity')

def verdict(root:Path,expected_ledger_sha256=None,expected_trust_sha256=None,expected_audit_floor=None,rollback_witness=False):
 """Admission never infers an external trust/ledger witness."""
 try:
  need(expected_ledger_sha256 is not None and expected_trust_sha256 is not None and expected_audit_floor is not None,'external witness missing')
  f=dec((root/'fence').read_bytes(),FENCE);need(f['mode']=='OPEN','fence closed')
  slots=[dec((root/f'state.{i}').read_bytes(),STATE) for i in (0,1)]
  for i,s in enumerate(slots):need(s['seq']%2==i,'slot parity')
  a,b=sorted(slots,key=lambda x:x['seq'])
  pair(a,b,rollback_witness=rollback_witness)
  need(b['phase']=='SERVING','not serving')
  need(b['seq']==f['base_seq'] and b['epoch']==f['epoch'] and b['serving']==f['generation'] and b['transaction_id']==f['transaction_id'],'fence state')
  need(b['ledger_sha256']==expected_ledger_sha256 and b['trust_sha256']==expected_trust_sha256,'external digests')
  need((b['audit_floor_seq'],b['audit_floor_sha256'])==expected_audit_floor,'external Audit floor')
  return 'SERVING'
 except (Invalid,OSError,UnicodeError,TypeError,KeyError,OverflowError,ValueError):return 'CLOSED'
