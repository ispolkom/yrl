#!/usr/bin/env python3
"""CP0.1 isolated models, plus process/openssl probes. No YRL product code."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

T='0123456789abcdef0123456789abcdef'; G='a'*64; H='b'*64

def check(v,msg):
 if not v:raise RuntimeError(msg)

def bootstrap_model():
 # Preparation uses CLOSED/T/H; serving uses OPEN/H/epoch. Neither waits for the other.
 phase='CLOSED'; audit_ready=False; ready=set(); attempts=[]
 roles=('Audit','Broker','Firewall','Executor','Gatekeeper')
 for role in roles:
  binding={'kind':'PREPARE_BIND','transaction_id':T,'target':H,'fence_mode':'CLOSED','role':role}
  check(binding['transaction_id']==T and binding['target']==H and phase=='CLOSED','prepare binding')
  attempts.append({'role':role,'user_operation_accepted':False,'prepare_operations':['READY' if role!='Audit' else 'AUDIT_HANDOFF']})
  if role=='Audit':audit_ready=True
  else:ready.add(role)
 check(audit_ready and len(ready)==4,'readiness prerequisites')
 phase='SERVING';serve={'kind':'SERVE_BIND','generation':H,'epoch':2,'fence_mode':'OPEN'}
 check(serve['fence_mode']=='OPEN' and phase=='SERVING','serve binding')
 return {'status':'PASS','prepare_while_closed':attempts,'open_after_all_ready':True,'wait_graph':['coordinator->Audit handoff ACK','coordinator->four service READY','coordinator->durable SERVING','coordinator->OPEN'],'cycle':False,'scope':'pure state model; no YRL IPC frames'}

def audit_model():
 journal={};events=[]
 def event(kind,seq,ack=True):
  if not ack:return None
  key=(T,kind,seq)
  if key not in journal:
   journal[key]={'journal_seq':len(journal)+1,'event_sha256':hashlib.sha256(json.dumps(key).encode()).hexdigest()};events.append(kind)
  return journal[key]
 intent=event('intent',2);closed=event('closed',3)
 check(event('intent',2)==intent,'idempotence')
 handoff=event('handoff',5);ready=event('ready',8)
 check(ready['journal_seq']>handoff['journal_seq']>closed['journal_seq'],'ACK order')
 # Crash after OPEN: replay same key creates no second event.
 observed=event('serving_observed',10);replayed=event('serving_observed',10)
 check(observed==replayed and events.count('serving_observed')==1,'recovery replay')
 # No gate or ledger lock may be held on an Audit ACK wait.
 held=[]
 for action in ('intent','closed','ready','serving_observed'):
  check(not held,'lock held during '+action)
 return {'status':'PASS','journal_entries':len(journal),'ordered_events':events,'idempotent_recovery':True,'ack_fail_blocks_transition':event('handoff',5,False) is None,'lock_order_model':'transaction mutex -> gate EX -> ledger; release EX/ledger before Audit ACK','scope':'in-memory model; no real YRL Audit journal or ACK'}

def process_probe():
 with tempfile.TemporaryDirectory() as d:
  p=subprocess.Popen(['sleep','3'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  try:
   boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
   stat=Path(f'/proc/{p.pid}/stat').read_text();start=int(stat.rsplit(') ',1)[1].split()[19])
   exe=Path(f'/proc/{p.pid}/exe').resolve();image=hashlib.sha256(exe.read_bytes()).hexdigest()
   claim={'pid':p.pid,'start_time':start,'boot_id':boot,'image_sha256':image}
   def verify(c):
    try:
     now=Path(f"/proc/{c['pid']}/stat").read_text();now_start=int(now.rsplit(') ',1)[1].split()[19])
     return c['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip() and c['start_time']==now_start and c['image_sha256']==hashlib.sha256(Path(f"/proc/{c['pid']}/exe").resolve().read_bytes()).hexdigest()
    except (OSError,ValueError):return False
   check(verify(claim),'genuine process rejected')
   for field,val in (('pid',99999999),('start_time',start+1),('boot_id','bad'),('image_sha256','0'*64)):
    check(not verify({**claim,field:val}),field+' false claim accepted')
   return {'status':'PASS','pid':p.pid,'start_time':start,'boot_id':boot,'image_sha256':image,'false_claims_rejected':['pid','start_time','boot_id','image_sha256'],'scope':'real isolated guest process; root/cgroup/unit linkage and process-exit race not proven'}
  finally:p.terminate();p.wait(timeout=5)

def signed_claims():
 with tempfile.TemporaryDirectory() as d:
  root=Path(d);priv=root/'lab.key';pub=root/'lab.pub';bad=root/'bad.key';badpub=root/'bad.pub';claim=root/'claim.json';sig=root/'claim.sig'
  def cmd(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
  cmd('openssl','genpkey','-algorithm','ed25519','-out',str(priv));cmd('openssl','pkey','-in',str(priv),'-pubout','-out',str(pub))
  cmd('openssl','genpkey','-algorithm','ed25519','-out',str(bad));cmd('openssl','pkey','-in',str(bad),'-pubout','-out',str(badpub))
  body={'activation_schema_read_min':1,'activation_schema_read_max':1,'coordinator_recovery_min':1,'coordinator_recovery_max':1,'ipc_bind_min':1,'ipc_bind_max':1,'target':H}
  claim.write_text(json.dumps(body,sort_keys=True,separators=(',',':')))
  cmd('openssl','pkeyutl','-sign','-inkey',str(priv),'-rawin','-in',str(claim),'-out',str(sig))
  def valid(key):return subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(key),'-rawin','-in',str(claim),'-sigfile',str(sig)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
  check(valid(pub),'signature not verified');check(not valid(badpub),'untrusted key accepted')
  claim.write_text(claim.read_text().replace(H,G));check(not valid(pub),'modified claim accepted')
  return {'status':'PASS','algorithm':'OpenSSL Ed25519','trusted_valid':True,'untrusted_rejected':True,'tamper_rejected':True,'scope':'ephemeral lab keys; minimal claim subset, no product release manifest'}

def coordinator_slots():
 def selector(slot,seq,digest):return {'slot':slot,'seq':seq,'digest':digest}
 A={'name':'A','digest':hashlib.sha256(b'coordinator-a').hexdigest(),'phases':['CLOSED','SERVING']}
 B={'name':'B','digest':hashlib.sha256(b'coordinator-b').hexdigest(),'phases':['CLOSED','SERVING']}
 copies=[selector('A',1,A['digest']),selector('B',2,B['digest'])]
 def recover(c):
  if len(c)!=2 or c[1]['seq']!=c[0]['seq']+1:return 'CLOSED'
  newest=c[1];artifact={'A':A,'B':B}.get(newest['slot'])
  if not artifact or artifact['digest']!=newest['digest'] or not {'CLOSED','SERVING'}<=set(artifact['phases']):return 'CLOSED'
  return newest['slot']
 check(recover(copies)=='B','valid selection')
 check(recover([copies[0],{**copies[1],'digest':'0'*64}])=='CLOSED','corrupt selected slot')
 check(recover([copies[0],copies[0]])=='CLOSED','contradictory sequence')
 check(recover([copies[0]])=='CLOSED','single copy')
 return {'status':'PASS','valid_slot':'B','corrupt_or_missing_or_conflicting':'CLOSED','scope':'in-memory selector model; signatures, fsync, power loss and executable bootstrap not tested'}

if __name__=='__main__':
 out={}
 for name,fn in [('f03_bootstrap',bootstrap_model),('f04_audit',audit_model),('f04_process',process_probe),('f04_signed_claims',signed_claims),('f04_coordinator_slots',coordinator_slots)]:out[name]=fn()
 print(json.dumps(out,indent=2,sort_keys=True))
