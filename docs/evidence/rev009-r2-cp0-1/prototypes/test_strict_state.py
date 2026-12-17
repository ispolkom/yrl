#!/usr/bin/env python3
import copy
import json
from pathlib import Path
import tempfile
import unittest
import strict_state as m

H='a'*64
T='0123456789abcdef0123456789abcdef'
G={'manifest_sha256':H,'number':1}
J={'manifest_sha256':'b'*64,'number':2}

def state(seq):
 return {'allowed_start':copy.deepcopy(G),'audit_ready_seq':None,'audit_tail_sha256':None,'data_format':1,'epoch':1,'ledger_sha256':H,'max_release':1,'metadata_expiry':0,'phase':'SERVING','seq':seq,'serving':copy.deepcopy(G),'source':None,'target':None,'time_floor':0,'transaction_id':None,'trust_sha256':H}
def fence(seq=2): return {'base_seq':seq,'epoch':1,'generation':copy.deepcopy(G),'mode':'OPEN','transaction_id':None}

def write(root,a,b,f):
 for n,s in ((0,a),(1,b)): (root/f'state.{n}').write_bytes(m.encode(m.STATE,s))
 (root/'fence').write_bytes(m.encode(m.FENCE,f))

class StrictState(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
  self.a=state(2);self.b=state(1);self.f=fence();write(self.root,self.a,self.b,self.f)
 def check_closed(self,a=None,b=None,f=None):
  write(self.root,a or self.a,b or self.b,f or self.f)
  self.assertEqual(m.verdict(self.root),'CLOSED')
 def test_valid_bootstrap_pair(self): self.assertEqual(m.verdict(self.root),'SERVING')
 def test_reverse_parity(self): self.check_closed(state(1),state(2))
 def test_bool_seq(self): self.check_closed(b={**self.b,'seq':True})
 def test_u64_bounds(self):
  for v in (-1,2**64,1.2,'1'):
   with self.subTest(v=v): self.check_closed(a={**self.a,'epoch':v})
 def test_digest_formats(self):
  for field in ('trust_sha256','ledger_sha256'):
   for bad in ('invalid','A'*64,'a'*63):
    with self.subTest(field=field,bad=bad): self.check_closed(a={**self.a,field:bad})
 def test_nested_generation(self):
  for bad in ({'number':1},{'number':True,'manifest_sha256':H},{'number':1,'manifest_sha256':'bad'},{'number':1,'manifest_sha256':H,'extra':0}):
   with self.subTest(bad=bad):self.check_closed(a={**self.a,'serving':bad})
 def test_field_set(self):
  a=copy.deepcopy(self.a);del a['trust_sha256'];self.check_closed(a=a)
  self.check_closed(a={**self.a,'extra':1})
 def test_nullable_and_phase(self):
  self.check_closed(a={**self.a,'audit_ready_seq':1})
  self.check_closed(a={**self.a,'phase':'CLOSED'})
  self.check_closed(a={**self.a,'transaction_id':T})
  self.check_closed(a={**self.a,'serving':None})
 def test_transaction(self):
  self.check_closed(a={**self.a,'transaction_id':'x'*32})
  self.check_closed(f={**self.f,'transaction_id':T})
 def test_sequence_and_transition(self):
  self.check_closed(b=state(0))
  self.check_closed(b=state(2))
  b=state(1);b['phase']='PREPARED';self.check_closed(b=b)
 def test_monotonic_floors(self):
  for field in ('max_release','time_floor','metadata_expiry'):
   b=state(1);b[field]=2 if field!='max_release' else 3
   with self.subTest(field=field): self.check_closed(b=b)
  self.check_closed(a={**self.a,'data_format':2})
 def test_fence_binding(self):
  for field,bad in (('base_seq',1),('epoch',2),('generation',J),('mode','CLOSED')):
   with self.subTest(field=field):self.check_closed(f={**self.f,field:bad})
  (self.root/'fence').unlink();self.assertEqual(m.verdict(self.root),'CLOSED')
 def test_valid_transition_edges(self):
  older=state(2)
  newer=state(3);newer.update(phase='PREPARED',serving=None,allowed_start=None,source=G,target=J,transaction_id=T)
  m.validate_state(newer);m.validate_pair(older,newer)
  closed=copy.deepcopy(newer);closed['seq']=4;closed['phase']='CLOSED'
  m.validate_state(closed);m.validate_pair(newer,closed)
  stopped=copy.deepcopy(closed);stopped['seq']=5;stopped['phase']='OLD_STOPPED';stopped['allowed_start']=J
  m.validate_state(stopped);m.validate_pair(closed,stopped)
  audit=copy.deepcopy(stopped);audit.update(seq=6,phase='AUDIT_H',audit_ready_seq=1,audit_tail_sha256=H)
  m.validate_state(audit);m.validate_pair(stopped,audit)
  starting={**audit,'seq':7,'phase':'STARTING'};m.validate_state(starting);m.validate_pair(audit,starting)
  ready={**starting,'seq':8,'phase':'READY'};m.validate_state(ready);m.validate_pair(starting,ready)
  committing={**ready,'seq':9,'phase':'COMMITTING'};m.validate_state(committing);m.validate_pair(ready,committing)
  serving={**committing,'seq':10,'phase':'SERVING','epoch':2,'serving':J,'max_release':2};m.validate_state(serving);m.validate_pair(committing,serving)
 def test_invalid_transition_relation(self):
  older=state(2);newer=state(3);newer.update(phase='PREPARED',serving=None,allowed_start=None,source=G,target=J,transaction_id=T)
  bad={**newer,'epoch':2}
  with self.assertRaises(m.Invalid): m.validate_pair(older,bad)
  bad={**newer,'source':J,'target':G}
  with self.assertRaises(m.Invalid): m.validate_pair(older,bad)
 def test_recovery_and_closed_binding(self):
  older=state(2)
  newer=state(3);newer.update(phase='PREPARED',serving=None,allowed_start=None,source=G,target=J,transaction_id=T)
  f={**self.f,'mode':'CLOSED','transaction_id':T}
  write(self.root,older,newer,f)
  self.assertEqual(m.verdict(self.root),'CLOSED')
  self.assertEqual(m.closed_binding(self.root),'CONSISTENT_CLOSED')
  recovery={**newer,'seq':4,'phase':'RECOVERY_REQUIRED'}
  m.validate_state(recovery);m.validate_pair(newer,recovery)
  acked={**recovery,'audit_ready_seq':1,'audit_tail_sha256':H,'allowed_start':J}
  m.validate_state(acked)
  with self.assertRaises(m.Invalid):m.validate_pair(acked,{**acked,'seq':5,'audit_ready_seq':None,'audit_tail_sha256':None})
  with self.assertRaises(m.Invalid):m.validate_pair(acked,{**acked,'seq':5,'allowed_start':None})
  f={**f,'transaction_id':'f'*32};write(self.root,older,newer,f)
  self.assertEqual(m.closed_binding(self.root),'INCONSISTENT_CLOSED')
 def test_envelope(self):
  raw=(self.root/'state.0').read_bytes()
  for bad in (raw[:-1],raw+b'x',raw.replace(b'YRL-ACTIVATION-1',b'YRL-ACTIVATION-2',1),b'x'*4201):
   with self.subTest(bad=bad[:20]):
    (self.root/'state.0').write_bytes(bad);self.assertEqual(m.verdict(self.root),'CLOSED')
  (self.root/'state.0').write_bytes(raw)
  body=m.canonical(self.a).replace(b'"seq":2',b'"seq":2,"seq":2')
  import hashlib
  payload=m.STATE.encode()+b'\n'+str(len(body)).encode()+b'\n'+hashlib.sha256(body).hexdigest().encode()+b'\n'+body+b'\n'
  (self.root/'state.0').write_bytes(payload);self.assertEqual(m.verdict(self.root),'CLOSED')

if __name__=='__main__':unittest.main(verbosity=2)
