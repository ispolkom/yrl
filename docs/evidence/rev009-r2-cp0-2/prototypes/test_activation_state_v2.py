#!/usr/bin/env python3
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
import activation_state_v2 as m

H='a'*64
G={'manifest_sha256':H,'number':1}
def generation(n):return {'manifest_sha256':hashlib.sha256(f'gen{n}'.encode()).hexdigest(),'number':n}
def transaction(n):return hashlib.sha256(f'tx{n}'.encode()).hexdigest()[:32]
def ledger(n):return hashlib.sha256(f'ledger{n}'.encode()).hexdigest()
def initial(seq=1):return {'allowed_start':G,'audit_floor_seq':0,'audit_floor_sha256':None,'audit_ready_seq':None,'audit_tail_sha256':None,'data_format':1,'epoch':1,'ledger_sha256':ledger(1),'max_release':1,'metadata_expiry':0,'outcome':'bootstrap','phase':'SERVING','seq':seq,'serving':G,'source':None,'target':None,'time_floor':0,'transaction_id':None,'trust_sha256':H}
def update(old,n):
 src=old['serving'];tgt=generation(n);t=transaction(n);s={**old,'seq':old['seq']+1,'phase':'PREPARED','outcome':'pending','serving':None,'allowed_start':None,'source':src,'target':tgt,'transaction_id':t,'audit_ready_seq':None,'audit_tail_sha256':None};chain=[s]
 for phase in ('CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING','SERVING'):
  s={**s,'seq':s['seq']+1,'phase':phase}
  if phase=='OLD_STOPPED':s['allowed_start']=tgt
  if phase=='AUDIT_H':s.update(audit_floor_seq=n-1,audit_floor_sha256=hashlib.sha256(f'audit{n}'.encode()).hexdigest(),audit_ready_seq=n-1,audit_tail_sha256=hashlib.sha256(f'audit{n}'.encode()).hexdigest())
  if phase=='SERVING':s.update(outcome='forward',serving=tgt,epoch=old['epoch']+1,max_release=n,ledger_sha256=ledger(n))
  chain.append(s)
 return chain

def write_pair(root,a,b):
 for s in (a,b):(root/f"state.{s['seq']%2}").write_bytes(m.enc(m.STATE,s))
 f={'base_seq':b['seq'],'epoch':b['epoch'],'generation':b['serving'],'mode':'OPEN','transaction_id':b['transaction_id']}
 (root/'fence').write_bytes(m.enc(m.FENCE,f))

class Continuity(unittest.TestCase):
 def test_bootstrap_and_100_updates(self):
  a=initial(1);b=initial(2);m.pair(a,b)
  with tempfile.TemporaryDirectory() as d:
   write_pair(Path(d),a,b)
   self.assertEqual(m.verdict(Path(d),b['ledger_sha256'],H,(0,None)),'SERVING')
   old=b
   for n in range(2,102):
    chain=update(old,n)
    for next_ in chain:
     m.validate_state(next_);m.pair(old,next_);old=next_
    write_pair(Path(d),chain[-2],chain[-1])
    self.assertEqual(m.verdict(Path(d),old['ledger_sha256'],H,(old['audit_floor_seq'],old['audit_floor_sha256'])),'SERVING')
   self.assertEqual(old['serving']['number'],101)
 def test_f05_f06_and_edge_mutations(self):
  prev=initial(2);chain=update(prev,2);edges=list(zip([prev]+chain[:-1],chain))
  for a,b in edges:
   m.pair(a,b)
   guarded=['transaction_id','source','target','trust_sha256'] if a['phase']!='SERVING' else ['source','trust_sha256']
   if a['phase']!='COMMITTING':guarded+=['epoch']
   if a['phase'] not in ('SERVING','COMMITTING'):guarded+=['ledger_sha256']
   for field in guarded:
    bad=copy.deepcopy(b)
    bad[field]=transaction(999) if field=='transaction_id' else (generation(99) if field in ('source','target') else ('c'*64 if field=='trust_sha256' else (b[field]+1 if field=='epoch' else 'c'*64)))
    if bad[field]==b[field]:continue
    with self.subTest(edge=a['phase']+'->'+b['phase'],field=field):
     with self.assertRaises(m.Invalid):m.pair(a,bad)
   for field in ('allowed_start','serving'):
    bad={**b,field:generation(999)}
    with self.subTest(edge=a['phase']+'->'+b['phase'],field=field):
     with self.assertRaises(m.Invalid):m.pair(a,bad)
  committing,serving=edges[-1]
  changed_ack={**serving,'audit_floor_seq':2,'audit_floor_sha256':'c'*64,'audit_ready_seq':2,'audit_tail_sha256':'c'*64}
  with self.assertRaises(m.Invalid):m.pair(committing,changed_ack)
  with tempfile.TemporaryDirectory() as d:
   for field,value in (('transaction_id',transaction(999)),('source',generation(999))):
    bad={**serving,field:value};write_pair(Path(d),committing,bad)
    self.assertEqual(m.verdict(Path(d),bad['ledger_sha256'],H,(bad['audit_floor_seq'],bad['audit_floor_sha256'])),'CLOSED')
 def test_audit_reset_and_rollback_protection(self):
  old=initial(2);chain=update(old,2);served=chain[-1]
  second=update(served,3)
  self.assertIsNone(second[0]['audit_ready_seq'])
  self.assertEqual(second[0]['audit_floor_seq'],served['audit_floor_seq'])
  m.pair(served,second[0])
  with self.assertRaises(m.Invalid):m.pair(served,{**second[0],'audit_floor_seq':0,'audit_floor_sha256':None})
  with self.assertRaises(m.Invalid):m.pair(served,{**second[0],'audit_floor_sha256':'c'*64})
  failed={**second[1],'seq':second[1]['seq']+1,'phase':'RECOVERY_REQUIRED'}
  m.pair(second[1],failed)
  replay={**failed,'seq':failed['seq']+1};m.pair(failed,replay)
  with self.assertRaises(m.Invalid):m.pair(failed,{**replay,'transaction_id':transaction(999)})
  retry={**failed,'seq':failed['seq']+1,'phase':'CLOSED'};m.pair(failed,retry)
  rollback={**retry,'seq':retry['seq']+1,'phase':'SERVING','outcome':'rollback','serving':served['serving'],'allowed_start':served['serving']}
  with self.assertRaises(m.Invalid):m.pair(retry,rollback)
  m.pair(retry,rollback,rollback_witness=True)
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);write_pair(root,retry,rollback)
   self.assertEqual(m.verdict(root,rollback['ledger_sha256'],H,(rollback['audit_floor_seq'],rollback['audit_floor_sha256'])),'CLOSED')
   self.assertEqual(m.verdict(root,rollback['ledger_sha256'],H,(rollback['audit_floor_seq'],rollback['audit_floor_sha256']),rollback_witness=True),'SERVING')
  new_attempt={**update(rollback,3)[0],'transaction_id':transaction(1003)};m.pair(rollback,new_attempt)
  self.assertNotEqual(new_attempt['transaction_id'],rollback['transaction_id'])
  later=chain[3] # OLD_STOPPED
  with self.assertRaises(m.Invalid):m.pair(later,{**rollback,'seq':later['seq']+1})
 def test_recovery_edges_and_field_matrix(self):
  old=update(initial(2),2)[-1]
  chain=update(old,3)
  for current in chain[:-1]:
   recovery={**current,'seq':current['seq']+1,'phase':'RECOVERY_REQUIRED'}
   m.pair(current,recovery)
   replay={**recovery,'seq':recovery['seq']+1};m.pair(recovery,replay)
   for field,value in (('transaction_id',transaction(999)),('source',generation(999)),('target',generation(998)),('trust_sha256','c'*64),('epoch',current['epoch']+1),('ledger_sha256','c'*64),('data_format',2)):
    bad={**recovery,field:value}
    with self.subTest(from_phase=current['phase'],field=field):
     with self.assertRaises(m.Invalid):m.pair(current,bad)
  # Every recovery resume edge has a witness state with the same T/source/target.
  p=chain[0];c=chain[1];stopped=chain[2];audit=chain[3];starting=chain[4];ready=chain[5];committing=chain[6]
  for before,after in ((p,c),(c,stopped),(stopped,audit),(audit,starting),(starting,ready),(ready,committing)):
   recovery={**before,'seq':before['seq']+1,'phase':'RECOVERY_REQUIRED'}
   resumed={**after,'seq':recovery['seq']+1}
   m.pair(before,recovery);m.pair(recovery,resumed)
  for a,b in zip([old]+chain[:-1],chain):
   if a['phase']=='SERVING':continue
   for field in ('max_release','time_floor','metadata_expiry','audit_floor_seq'):
    if b[field]==0:continue
    bad={**b,field:b[field]-1}
    if field=='audit_floor_seq' and bad[field]==0:bad['audit_floor_sha256']=None
    with self.subTest(edge=a['phase']+'->'+b['phase'],floor=field):
     with self.assertRaises(m.Invalid):m.pair(a,bad)
 def test_external_witness_and_missing_slot(self):
  old=initial(2);chain=update(old,2);a,b=chain[-2:]
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);write_pair(root,a,b)
   self.assertEqual(m.verdict(root,b['ledger_sha256'],H,(b['audit_floor_seq'],b['audit_floor_sha256'])),'SERVING')
   self.assertEqual(m.verdict(root),'CLOSED')
   self.assertEqual(m.verdict(root,'bad',H,(b['audit_floor_seq'],b['audit_floor_sha256'])),'CLOSED')
   self.assertEqual(m.verdict(root,b['ledger_sha256'],H,(0,None)),'CLOSED')
   (root/f"state.{a['seq']%2}").unlink();self.assertEqual(m.verdict(root,b['ledger_sha256'],H,(b['audit_floor_seq'],b['audit_floor_sha256'])),'CLOSED')
 def test_numeric_floors_and_seq(self):
  a={**initial(2),'time_floor':5,'metadata_expiry':7}
  b=update(a,2)[0];m.pair(a,b)
  for field,value in (('time_floor',4),('metadata_expiry',6),('max_release',0),('data_format',2),('seq',a['seq']+2)):
   with self.subTest(field=field):
    with self.assertRaises(m.Invalid):m.pair(a,{**b,field:value})

if __name__=='__main__':unittest.main(verbosity=2)
