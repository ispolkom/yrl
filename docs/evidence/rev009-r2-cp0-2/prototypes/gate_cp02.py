#!/usr/bin/env python3
"""Independent bounded multi-process admission experiment; not a YRL service."""
import fcntl
import json
import multiprocessing as mp
import os
from pathlib import Path
import tempfile
import time

OPEN_G=b'OPEN|G|1|none\n'; CLOSED=b'CLOSED|G|1|0123456789abcdef0123456789abcdef\n'; OPEN_H=b'OPEN|H|2|0123456789abcdef0123456789abcdef\n'

def atomic(p,v):
 tmp=p.with_name(p.name+'.tmp-'+str(os.getpid()))
 fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
 try: os.write(fd,v);os.fsync(fd)
 finally:os.close(fd)
 os.replace(tmp,p)
 d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)

def permit(lock,fence,expected):
 try:
  if fence.read_bytes()!=expected:return None
  fd=os.open(lock,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
  fcntl.flock(fd,fcntl.LOCK_SH)
  # This check under SH is the admission linearization point.
  if fence.read_bytes()!=expected:
   os.close(fd);return None
  return fd
 except BaseException:
  if 'fd' in locals():os.close(fd)
  raise

def holder(lock,fence,entered,release):
 fd=permit(lock,fence,OPEN_G)
 if fd is None:raise RuntimeError('holder denied')
 entered.set()
 if not release.wait(5):raise TimeoutError('holder release')
 os.close(fd)

def raced_reader(lock,fence,prechecked,continue_,out):
 if fence.read_bytes()!=OPEN_G:raise RuntimeError('precheck did not see open')
 prechecked.set()
 if not continue_.wait(5):raise TimeoutError('race release')
 fd=os.open(lock,os.O_RDONLY|os.O_CLOEXEC)
 fcntl.flock(fd,fcntl.LOCK_SH)
 allowed=fence.read_bytes()==OPEN_G
 os.close(fd)
 out.put(allowed)

def load(lock,fence,stop,out):
 allowed=refused=0
 while not stop.is_set():
  fd=permit(lock,fence,OPEN_G)
  if fd is None:refused+=1
  else:allowed+=1;os.close(fd)
 out.put({'allowed':allowed,'refused':refused})

def join_ok(p):
 p.join(6)
 if p.is_alive():p.terminate();p.join(2);raise TimeoutError('child timeout: '+p.name)
 if p.exitcode!=0:raise RuntimeError('child exit '+p.name+': '+str(p.exitcode))

def load_valid(counts):
 # A stopped or never-scheduled load process is no evidence of writer progress.
 return type(counts) is dict and type(counts.get('allowed')) is int and type(counts.get('refused')) is int and counts['allowed']==0 and counts['refused']>0

def run():
 with tempfile.TemporaryDirectory(prefix='cp01-gate-') as name:
  root=Path(name);lock=root/'lock';fence=root/'fence';lock.write_bytes(b'');atomic(fence,OPEN_G)
  before=[]
  for _ in range(100):
   fd=permit(lock,fence,OPEN_G);before.append(fd is not None)
   if fd is not None:os.close(fd)
  entered=mp.Event();release=mp.Event();h=mp.Process(target=holder,name='holder',args=(lock,fence,entered,release));h.start()
  if not entered.wait(3):raise TimeoutError('holder entry')
  prechecked=mp.Event();continue_=mp.Event();raceout=mp.Queue();race=mp.Process(target=raced_reader,name='race',args=(lock,fence,prechecked,continue_,raceout));race.start()
  if not prechecked.wait(3):raise TimeoutError('race precheck')
  begin=time.monotonic_ns();atomic(fence,CLOSED);published=time.monotonic_ns()
  # Barriers ensure this phase is measured before the exclusive request.
  continue_.set();join_ok(race)
  raced_allowed=raceout.get(timeout=2)
  between=[]
  for _ in range(100):
   fd=permit(lock,fence,OPEN_G);between.append(fd is not None)
   if fd is not None:os.close(fd)
  continuous_stop=mp.Event();loadout=mp.Queue();p=mp.Process(target=load,name='refusal-load',args=(lock,fence,continuous_stop,loadout));p.start()
  writer=os.open(lock,os.O_RDONLY|os.O_CLOEXEC)
  try:
   fcntl.flock(writer,fcntl.LOCK_EX|fcntl.LOCK_NB)
   raise RuntimeError('EX acquired while long operation held SH')
  except BlockingIOError:pass
  time.sleep(0.1)
  drain_start=time.monotonic_ns();release.set()
  ex_start=time.monotonic_ns();acquired=None
  while time.monotonic_ns()-ex_start<2_000_000_000:
   try:fcntl.flock(writer,fcntl.LOCK_EX|fcntl.LOCK_NB);acquired=time.monotonic_ns();break
   except BlockingIOError:time.sleep(0.001)
  if acquired is None:raise TimeoutError('EX deadline; fence stays CLOSED')
  during=[]
  for _ in range(100):
   fd=permit(lock,fence,OPEN_G);during.append(fd is not None)
   if fd is not None:os.close(fd)
  fcntl.flock(writer,fcntl.LOCK_UN);os.close(writer)
  after=[]
  for _ in range(100):
   fd=permit(lock,fence,OPEN_G);after.append(fd is not None)
   if fd is not None:os.close(fd)
  continuous_stop.set();join_ok(p);join_ok(h)
  loadcounts=loadout.get(timeout=2)
  atomic(fence,OPEN_H)
  opened=[]
  for _ in range(100):
   fd=permit(lock,fence,OPEN_H);opened.append(fd is not None)
   if fd is not None:os.close(fd)
  result={'status':'PASS' if all(before) and not any(between+during+after) and all(opened) and not raced_allowed and load_valid(loadcounts) and not load_valid({'allowed':0,'refused':0}) else 'FAIL',
   'linearization':'mandatory fence read while holding SH; rename publishes CLOSED',
   'admissions':{'before_closed':sum(before),'closed_before_ex':sum(between),'while_ex':sum(during),'closed_after_ex':sum(after),'opened_h':sum(opened),'raced_precheck_open_then_sh_closed':int(raced_allowed),'continuous_closed_allowed':loadcounts['allowed'],'continuous_closed_refused':loadcounts['refused']},
   'fence_publish_ms':(published-begin)/1e6,'closed_hold_before_drain_ms':(drain_start-published)/1e6,'exclusive_wait_ms':(acquired-ex_start)/1e6,'children_exit_codes':{'holder':h.exitcode,'race':race.exitcode,'load':p.exitcode},'zero_processed_negative_control':'DETECTED' if not load_valid({'allowed':0,'refused':0}) else 'MISSED'}
  return result
if __name__=='__main__':
 result=run();print(json.dumps(result,indent=2,sort_keys=True));raise SystemExit(0 if result['status']=='PASS' else 1)
