#!/usr/bin/env python3
"""SQLite-backed laboratory Audit/ACK crash model; separate process per attempt."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

T='0123456789abcdef0123456789abcdef'
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':')).encode()
def event():return {'transaction_id':T,'kind':'handoff','state_seq':5,'target':'b'*64}
def connect(path):
 c=sqlite3.connect(path);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL')
 c.execute('CREATE TABLE IF NOT EXISTS events (transaction_id TEXT,kind TEXT,state_seq INTEGER,digest TEXT,seq INTEGER UNIQUE,PRIMARY KEY(transaction_id,kind,state_seq))')
 c.execute('CREATE TABLE IF NOT EXISTS ack (transaction_id TEXT,kind TEXT,state_seq INTEGER,digest TEXT,seq INTEGER,PRIMARY KEY(transaction_id,kind,state_seq))')
 return c
def rows(c,table):return c.execute(f'SELECT transaction_id,kind,state_seq,digest,seq FROM {table} ORDER BY seq').fetchall()
def step(root,mode):
 c=connect(root/'model.db');ev=event()
 if mode=='tamper_replay':ev['target']='c'*64
 key=(ev['transaction_id'],ev['kind'],ev['state_seq']);digest=hashlib.sha256(canonical(ev)).hexdigest()
 if mode=='before_write':os._exit(70)
 with c:
  old=c.execute('SELECT digest,seq FROM events WHERE transaction_id=? AND kind=? AND state_seq=?',key).fetchone()
  if old is None:
   seq=c.execute('SELECT COALESCE(MAX(seq),0)+1 FROM events').fetchone()[0]
   c.execute('INSERT INTO events VALUES (?,?,?,?,?)',(*key,digest,seq))
  else:
   if old[0]!=digest:raise RuntimeError('same id different digest')
   seq=old[1]
 if mode=='after_write':os._exit(71)
 ack={'transaction_id':T,'kind':'handoff','state_seq':5,'digest':digest,'seq':seq}
 if mode=='ack_lost':os._exit(72)
 print(json.dumps(ack),flush=True)
 if mode=='after_ack':os._exit(73)
 with c:
  existing=c.execute('SELECT digest,seq FROM ack WHERE transaction_id=? AND kind=? AND state_seq=?',key).fetchone()
  if existing is None:c.execute('INSERT INTO ack VALUES (?,?,?,?,?)',(*key,digest,seq))
  elif existing!=(digest,seq):raise RuntimeError('inconsistent saved ACK')
 c.close()

def check(v,why):
 if not v:raise RuntimeError(why)
def run():
 results={}
 for scenario,code in (('before_write',70),('after_write',71),('ack_lost',72),('delivered',73),('saved',0)):
  with tempfile.TemporaryDirectory(prefix='cp02-audit-') as name:
   root=Path(name);mode={'delivered':'after_ack','saved':'saved'}.get(scenario,scenario)
   cmd=[sys.executable,__file__,'step',str(root),mode]
   first=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
   check(first.returncode==code,'fault exit '+scenario)
   c=connect(root/'model.db') if (root/'model.db').exists() else None
   before=rows(c,'events') if c else [];before_ack=rows(c,'ack') if c else []
   if c:c.close()
   if scenario=='before_write':check(not before,'event written too early')
   else:check(len(before)==1,'event not durable')
   if scenario=='saved':check(len(before_ack)==1,'saved ACK missing')
   else:check(not before_ack,'ACK unexpectedly saved')
   if scenario in ('delivered','saved'):
    delivered=json.loads(first.stdout)
    check(delivered['transaction_id']==T and delivered['seq']==1 and delivered['digest']==before[0][3],'delivered ACK mismatch')
   else:check(not first.stdout,'unexpected ACK delivery')
   replay=subprocess.run([sys.executable,__file__,'step',str(root),'saved'],capture_output=True,text=True,timeout=10)
   check(replay.returncode==0,'restart failed')
   c=connect(root/'model.db');after=rows(c,'events');after_ack=rows(c,'ack');c.close()
   check(len(after)==len(after_ack)==1,'duplicate or missing record')
   check(after[0]==after_ack[0],'ACK mismatch')
   check(after[0][0]==T and after[0][2]==5 and len(after[0][3])==64 and after[0][4]==1,'T/digest/seq mismatch')
   bad=subprocess.run([sys.executable,__file__,'step',str(root),'tamper_replay'],capture_output=True,text=True,timeout=10)
   check(bad.returncode!=0,'same id changed digest accepted')
   c=connect(root/'model.db');check(rows(c,'events')==after and rows(c,'ack')==after_ack,'tamper changed durable data');c.close()
   results[scenario]={'first_exit':code,'before_events':len(before),'before_saved_ack':len(before_ack),'restart_exit':0,'after_events':len(after),'after_saved_ack':len(after_ack),'seq':after[0][4],'digest':after[0][3]}
 return {'status':'PASS','scenarios':results,'scope':'separate actual Python processes with SQLite FULL; not YRL Audit journal or authenticated ACK'}
if __name__=='__main__':
 if len(sys.argv)>1 and sys.argv[1]=='step':step(Path(sys.argv[2]),sys.argv[3])
 else:print(json.dumps(run(),indent=2,sort_keys=True))
