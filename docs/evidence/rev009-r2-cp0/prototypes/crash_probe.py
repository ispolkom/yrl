#!/usr/bin/env python3
"""Crash-boundary model for separate pre-fence, two state slots and observed event."""
import fcntl,hashlib,json,os,signal,tempfile,time
from pathlib import Path
T='0123456789abcdef0123456789abcdef'
def enc(obj):
 body=json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
 return body+b'\n'+hashlib.sha256(body).hexdigest().encode()+b'\n'
def dec(path):
 try:
  body,digest,_=path.read_bytes().split(b'\n')
  if hashlib.sha256(body).hexdigest().encode()!=digest:return None
  return json.loads(body)
 except (ValueError,OSError,json.JSONDecodeError):return None
def put(path,obj):
 tmp=path.with_name(path.name+'.tmp')
 fd=os.open(tmp,os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
 try:os.write(fd,enc(obj));os.fsync(fd)
 finally:os.close(fd)
 os.replace(tmp,path)
 d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
def run_once(point):
 with tempfile.TemporaryDirectory(prefix='cp0-crash-') as name:
  p=Path(name);lock=p/'lock';lock.write_bytes(b'')
  g={'seq':1,'phase':'SERVING','generation':'G','epoch':1,'transaction_id':None}
  h={'seq':2,'phase':'SERVING','generation':'H','epoch':2,'transaction_id':T}
  put(p/'state.0',g);put(p/'fence',{'mode':'OPEN','generation':'G','epoch':1,'transaction_id':None})
  r,w=os.pipe()
  pid=os.fork()
  if pid==0:
   os.close(r)
   def halt(when):
    if when==point:os.write(w,b'!');signal.pause()
   halt('before_fence')
   put(p/'fence',{'mode':'CLOSED','generation':'G','epoch':1,'transaction_id':T})
   halt('after_fence')
   fd=os.open(lock,os.O_RDONLY);fcntl.flock(fd,fcntl.LOCK_EX)
   halt('after_ex')
   temp=p/'state.1.tmp'
   temp.write_bytes(enc(h));halt('during_state_write')
   os.replace(temp,p/'state.1');d=os.open(p,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
   halt('before_reopen')
   put(p/'fence',{'mode':'OPEN','generation':'H','epoch':2,'transaction_id':T})
   halt('after_reopen_before_observed')
   (p/'observed').write_text(T)
   os._exit(0)
  os.close(w);assert os.read(r,1)==b'!';os.kill(pid,signal.SIGKILL);os.waitpid(pid,0);os.close(r)
  f=dec(p/'fence');states=[dec(p/'state.0'),dec(p/'state.1')]
  valid=[x for x in states if x]
  top=max(valid,key=lambda x:x['seq'])
  if f and f['mode']=='OPEN' and f['generation']==top['generation'] and f['epoch']==top['epoch'] and f['transaction_id']==top['transaction_id']:
   serving=top['generation']
  else:serving=None
  expected='G' if point=='before_fence' else 'H' if point=='after_reopen_before_observed' else None
  return {'point':point,'fence_mode':f['mode'] if f else None,'latest_state':top['generation'],'serving':serving,'expected':expected,'pass':serving==expected,'observed_event_exists':(p/'observed').exists()}
points=['before_fence','after_fence','after_ex','during_state_write','before_reopen','after_reopen_before_observed']
results=[run_once(p) for p in points]
print(json.dumps({'status':'PASS' if all(x['pass'] for x in results) else 'FAIL','model_only':True,'cases':results},indent=2))
