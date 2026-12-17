#!/usr/bin/env python3
"""Independent RED checks against unchanged CP0.1 experimental sources."""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import tempfile

old_dir=Path(__file__).resolve().parents[2]/'rev009-r2-cp0-1/prototypes'
def load(name):
 spec=importlib.util.spec_from_file_location(name,old_dir/(name+'.py')); mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
m=load('strict_state')
H='a'*64;G={'manifest_sha256':H,'number':1};J={'manifest_sha256':'b'*64,'number':2};T='0123456789abcdef0123456789abcdef';U='f'*32
base={'allowed_start':J,'audit_ready_seq':1,'audit_tail_sha256':H,'data_format':1,'epoch':1,'ledger_sha256':H,'max_release':2,'metadata_expiry':0,'phase':'COMMITTING','seq':9,'serving':None,'source':G,'target':J,'time_floor':0,'transaction_id':T,'trust_sha256':H}
serve={**base,'phase':'SERVING','seq':10,'epoch':2,'serving':J}
def verdict(older,newer):
 with tempfile.TemporaryDirectory() as d:
  r=Path(d);(r/'state.1').write_bytes(m.encode(m.STATE,older));(r/'state.0').write_bytes(m.encode(m.STATE,newer))
  f={'base_seq':10,'epoch':newer['epoch'],'generation':J,'mode':'OPEN','transaction_id':newer['transaction_id']}
  (r/'fence').write_bytes(m.encode(m.FENCE,f));return m.verdict(r)
f05=verdict(base,{**serve,'transaction_id':U})
f06=verdict(base,{**serve,'source':{'manifest_sha256':'c'*64,'number':1}})
next_prepare={**serve,'seq':11,'phase':'PREPARED','serving':None,'allowed_start':None,'source':J,'target':{'manifest_sha256':'d'*64,'number':3},'transaction_id':U,'audit_ready_seq':None,'audit_tail_sha256':None}
try:m.validate_state(next_prepare);m.validate_pair(serve,next_prepare);f07='ACCEPTED'
except Exception as e:f07=type(e).__name__+': '+str(e)
s=ast.parse((old_dir/'activation_models.py').read_text());audit=next(n for n in s.body if isinstance(n,ast.FunctionDef) and n.name=='audit_model');source=(old_dir/'activation_models.py').read_text().splitlines();f08=[{'line':i+1,'text':x.strip()} for i,x in enumerate(source) if 'if not ack:return None' in x];f09=[{'line':i+1,'text':x.strip()} for i,x in enumerate(source) if 'held=[]' in x or "check(not held" in x]
gate=(old_dir/'gate_cp01.py').read_text();load_guard='continuous_closed_refused' in gate and "loadcounts['refused']>0" in gate
out={'source_head':'9ec1f0b6c196d7254f1e26cc82ca163050ff8ab2','f05_changed_T_verdict':f05,'f06_changed_source_verdict':f06,'f07_second_update':f07,'f08_ack_loss_early_return':f08,'f09_empty_lock_model':f09,'load_guard_requires_processed_requests':load_guard}
print(json.dumps(out,indent=2,sort_keys=True))
if not (f05=='SERVING' and f06=='SERVING' and f07.startswith('Invalid: audit floor') and f08 and f09 and not load_guard):raise SystemExit(1)
